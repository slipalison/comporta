package mask

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"

	"github.com/slipalison/comporta/internal/guard"
	"github.com/slipalison/comporta/internal/model"
)

// planNode is one node of PostgreSQL's EXPLAIN (VERBOSE, FORMAT JSON).
type planNode struct {
	NodeType     string      `json:"Node Type"`
	Output       []string    `json:"Output"`
	Relation     string      `json:"Relation Name"`
	Schema       string      `json:"Schema"`
	Alias        string      `json:"Alias"`
	CTEName      string      `json:"CTE Name"`
	SubplanName  string      `json:"Subplan Name"`
	Parent       string      `json:"Parent Relationship"`
	FunctionName string      `json:"Function Name"`
	FunctionCall string      `json:"Function Call"`
	Plans        []*planNode `json:"Plans"`
}

type relation struct{ schema, name string }

// plan indexes a statement's plan by the aliases its expressions use.
type plan struct {
	c    *Catalog
	root *planNode
	// rels: alias of a scanned table → the table.
	rels map[string]relation
	// derived: alias of a subquery, CTE, function or VALUES scan → the
	// nodes whose expressions define its columns.
	derived map[string][]*planNode
	visited map[*planNode]bool
}

var errNoPlan = errors.New("empty plan")

func (c *Catalog) parsePlan(planJSON []byte) (*plan, error) {
	var doc []struct {
		Plan *planNode `json:"Plan"`
	}
	if err := json.Unmarshal(planJSON, &doc); err != nil {
		return nil, err
	}
	if len(doc) == 0 || doc[0].Plan == nil {
		return nil, errNoPlan
	}
	p := &plan{c: c, root: doc[0].Plan, rels: map[string]relation{}, derived: map[string][]*planNode{}, visited: map[*planNode]bool{}}
	ctes := map[string]*planNode{}
	var scans []*planNode
	walk(p.root, func(n *planNode) {
		if name, ok := strings.CutPrefix(n.SubplanName, "CTE "); ok {
			ctes[strings.ToLower(name)] = n
		}
		alias := strings.ToLower(n.Alias)
		switch {
		case n.Relation != "":
			p.rels[alias] = relation{schema: n.Schema, name: n.Relation}
		case n.NodeType == "Subquery Scan":
			p.derived[alias] = children(n)
		case n.CTEName != "":
			scans = append(scans, n)
		case alias != "":
			// Function, table function, VALUES and tuplestore scans: their
			// own expressions are all there is to see.
			p.derived[alias] = []*planNode{n}
		}
	})
	for _, n := range scans {
		if cte := ctes[strings.ToLower(n.CTEName)]; cte != nil {
			p.derived[strings.ToLower(n.Alias)] = []*planNode{cte}
		}
	}
	return p, nil
}

func walk(n *planNode, f func(*planNode)) {
	f(n)
	for _, ch := range n.Plans {
		walk(ch, f)
	}
}

// children are a node's input plans, without its InitPlans and SubPlans.
func children(n *planNode) []*planNode {
	var out []*planNode
	for _, ch := range n.Plans {
		if ch.Parent != "InitPlan" && ch.Parent != "SubPlan" {
			out = append(out, ch)
		}
	}
	return out
}

// Nodes whose i-th output is the union of their inputs' i-th outputs.
var setNodes = map[string]bool{"Append": true, "Merge Append": true, "Recursive Union": true, "SetOp": true}

// PlanTaint decides the given result columns (indexes into the statement's
// output) from the statement's plan: a column is tainted when its
// expression, followed through subqueries, CTEs and set operations, reads a
// masked column, a whole row of a marked object, or something the plan does
// not show (a VALUES list, an unknown alias).
func (c *Catalog) PlanTaint(planJSON []byte, cols []int) ([]bool, error) {
	p, err := c.parsePlan(planJSON)
	if err != nil {
		return nil, err
	}
	out := make([]bool, len(cols))
	for k, i := range cols {
		p.visited = map[*planNode]bool{}
		out[k] = p.columnTainted(p.root, i)
	}
	return out, nil
}

func (p *plan) columnTainted(n *planNode, i int) bool {
	if i >= len(n.Output) {
		return true
	}
	if p.exprTainted(n.Output[i]) {
		return true
	}
	if setNodes[n.NodeType] {
		for _, ch := range children(n) {
			if p.columnTainted(ch, i) {
				return true
			}
		}
	}
	return false
}

// exprTainted checks one expression as EXPLAIN VERBOSE prints it.
func (p *plan) exprTainted(expr string) bool {
	sc, err := guard.ScanSQL(model.Postgres, expr)
	if err != nil {
		return true
	}
	if len(sc.Match(p.c.Policy.Fields())) > 0 || len(sc.Match(p.c.Tainted)) > 0 {
		return true
	}
	for _, fn := range sc.Calls() {
		if p.c.Marked[fn] {
			return true // a routine that reads masked data
		}
	}
	for _, r := range sc.Refs() {
		if !r.Call && p.refTainted(r) {
			return true
		}
	}
	return false
}

func (p *plan) refTainted(r guard.Ref) bool {
	if rel, ok := p.rels[r.Qualifier]; ok {
		if r.Name == "*" {
			return p.c.Marked[key(rel.name)]
		}
		return p.c.Policy.Match(rel.schema, rel.name, r.Name) || p.c.Tainted[key(rel.name)]
	}
	nodes, ok := p.derived[r.Qualifier]
	if !ok {
		return true
	}
	for _, n := range nodes {
		if p.nodeTainted(n) {
			return true
		}
	}
	return false
}

// nodeTainted checks every expression a derived relation's node produces:
// all its columns, since EXPLAIN does not say which one a reference means.
func (p *plan) nodeTainted(n *planNode) bool {
	if p.visited[n] {
		return false
	}
	p.visited[n] = true
	if n.NodeType == "Values Scan" {
		return true // the VALUES list is not in the plan
	}
	if n.FunctionCall != "" && p.exprTainted(n.FunctionCall) {
		return true
	}
	for _, e := range n.Output {
		if p.exprTainted(e) {
			return true
		}
	}
	if setNodes[n.NodeType] {
		for _, ch := range children(n) {
			if p.nodeTainted(ch) {
				return true
			}
		}
	}
	return false
}

// bareColumn matches an output that is just a column ("cpf", "u.cpf"):
// scans list them for the columns they pass up, used or not.
var bareColumn = regexp.MustCompile(`^(("[^"]+"|[\w$]+)\.)?("[^"]+"|[\w$]+)$`)

// PlanWriteTaint reports whether a write's plan computes something from
// masked data (a whole row of a marked object, an expression over a masked
// column) that it could store. Bare column outputs are skipped: scans list
// every column of the table they read, whether the write uses it or not.
func (c *Catalog) PlanWriteTaint(planJSON []byte) (bool, error) {
	p, err := c.parsePlan(planJSON)
	if err != nil {
		return false, err
	}
	tainted := false
	walk(p.root, func(n *planNode) {
		if tainted {
			return
		}
		if n.FunctionCall != "" && p.exprTainted(n.FunctionCall) {
			tainted = true
			return
		}
		for _, e := range n.Output {
			if !bareColumn.MatchString(e) && p.exprTainted(e) {
				tainted = true
				return
			}
		}
	})
	return tainted, nil
}
