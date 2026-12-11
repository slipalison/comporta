package mask

import (
	"encoding/json"
	"errors"
	"maps"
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
	c *Catalog
	// fields: the masked names that count in the plan's expressions (the
	// statement's, and those of the relations it scans); scanned: only the
	// latter, by schema-qualified relation.
	fields, scanned map[string]bool
	root            *planNode
	// rels: alias of a scanned table → the table.
	rels map[string]relation
	// members: alias of an inheritance parent or partitioned table → the
	// tables its scans read. PostgreSQL expands users into scans aliased
	// users_1, users_2... but prints the parent's alias (users.name) above
	// the Append.
	members map[string][]relation
	// derived: alias of a subquery, CTE, function or VALUES scan → the
	// nodes whose expressions define its columns.
	derived map[string][]*planNode
	// subplans: "subplan 1", "initplan 2" and, before PostgreSQL 16, "$0"
	// for the parameters an InitPlan returns → the subplan's node.
	subplans map[string]*planNode
	// setTainted: aliases scanned under a set operation that returns
	// something tainted. Above a UNION, EXPLAIN prints each output as its
	// first arm's expression (users.name), whatever the other arms read.
	setTainted map[string]bool
	visited    map[*planNode]bool
}

// subplanRef finds the subplans an expression uses: (SubPlan 1),
// (InitPlan 1).col1, or $0 on PostgreSQL 15 and older.
var subplanRef = regexp.MustCompile(`(?i)\b(subplan|initplan) (\d+)|\$(\d+)`)

// initplanParams reads the "(returns $0,$1)" of an InitPlan's name.
var initplanParams = regexp.MustCompile(`\$\d+`)

var errNoPlan = errors.New("empty plan")

// memberAlias is how PostgreSQL names the scans of an expanded inheritance
// tree or partitioned table: the parent's alias, an underscore, a number.
var memberAlias = regexp.MustCompile(`^(.+)_\d+$`)

func (c *Catalog) parsePlan(planJSON []byte, st *Statement) (*plan, error) {
	var doc []struct {
		Plan *planNode `json:"Plan"`
	}
	if err := json.Unmarshal(planJSON, &doc); err != nil {
		return nil, err
	}
	if len(doc) == 0 || doc[0].Plan == nil {
		return nil, errNoPlan
	}
	p := &plan{c: c, fields: maps.Clone(st.Fields), root: doc[0].Plan, rels: map[string]relation{}, derived: map[string][]*planNode{},
		members: map[string][]relation{}, subplans: map[string]*planNode{}, visited: map[*planNode]bool{}}
	ctes := map[string]*planNode{}
	var scans []*planNode
	walk(p.root, func(n *planNode) {
		if name, ok := strings.CutPrefix(n.SubplanName, "CTE "); ok {
			ctes[strings.ToLower(name)] = n
		}
		p.indexSubplan(n)
		alias := strings.ToLower(n.Alias)
		switch {
		case n.Relation != "":
			p.rels[alias] = relation{schema: n.Schema, name: n.Relation}
			if m := memberAlias.FindStringSubmatch(alias); m != nil {
				p.members[m[1]] = append(p.members[m[1]], p.rels[alias])
			}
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
	p.scanned = p.scannedFields()
	for f := range p.scanned {
		p.fields[f] = true
	}
	p.markSets()
	return p, nil
}

// bareTainted: an unqualified column of the plan's single relation is masked.
func (p *plan) bareTainted(sc *guard.Scan, rel relation) bool {
	for _, n := range sc.BareNames() {
		if p.relTainted(rel, n) {
			return true
		}
	}
	return false
}

// single returns the plan's relation when it scans just one and nothing
// else: EXPLAIN VERBOSE then prints its columns without qualifier.
func (p *plan) single() (relation, bool) {
	if len(p.rels) != 1 || len(p.members) > 0 || len(p.derived) > 0 {
		return relation{}, false
	}
	for _, rel := range p.rels {
		return rel, true
	}
	return relation{}, false
}

// aliases are the qualifiers refTainted resolves.
func (p *plan) aliases() map[string]bool {
	out := map[string]bool{}
	for a := range p.rels {
		out[a] = true
	}
	for a := range p.members {
		out[a] = true
	}
	for a := range p.derived {
		out[a] = true
	}
	return out
}

// scannedFields are the masked names of the relations the plan scans, by
// their schema-qualified name: with only crm.contacts.tax_id masked, an
// expression over public.contacts.tax_id reads nothing masked.
func (p *plan) scannedFields() map[string]bool {
	out := map[string]bool{}
	for _, rel := range p.rels {
		for f := range p.c.relFields(rel.schema, rel.name) {
			out[f] = true
		}
	}
	return out
}

// markSets fills setTainted, inner set operations first.
func (p *plan) markSets() {
	p.setTainted = map[string]bool{}
	var sets []*planNode
	walk(p.root, func(n *planNode) {
		if setNodes[n.NodeType] && !inheritanceAppend(n) {
			sets = append(sets, n)
		}
	})
	for k := len(sets) - 1; k >= 0; k-- {
		if p.anyColumnTainted(sets[k]) {
			walk(sets[k], func(n *planNode) {
				alias := strings.ToLower(n.Alias)
				p.setTainted[alias] = true
				if m := memberAlias.FindStringSubmatch(alias); m != nil {
					p.setTainted[m[1]] = true
				}
			})
		}
	}
}

func (p *plan) anyColumnTainted(n *planNode) bool {
	for i := range outputWidth(n) {
		p.visited = map[*planNode]bool{}
		if p.columnTainted(n, i) {
			return true
		}
	}
	return false
}

// outputWidth is how many columns a node returns; an Append may print none
// and leave them to its inputs.
func outputWidth(n *planNode) int {
	width := len(n.Output)
	if width == 0 && setNodes[n.NodeType] {
		for _, ch := range children(n) {
			width = max(width, outputWidth(ch))
		}
	}
	return width
}

// inheritanceAppend tells an Append that only expands one inheritance tree
// or partitioned table (scans users_1, users_2... with the same outputs)
// from a set operation.
func inheritanceAppend(n *planNode) bool {
	parent, outputs := "", ""
	for i, ch := range children(n) {
		m := memberAlias.FindStringSubmatch(strings.ToLower(ch.Alias))
		if ch.Relation == "" || m == nil {
			return false
		}
		out := strings.ReplaceAll(strings.Join(ch.Output, "\x00"), ch.Alias+".", "")
		if i == 0 {
			parent, outputs = m[1], out
		} else if m[1] != parent || out != outputs {
			return false
		}
	}
	return parent != ""
}

func (p *plan) indexSubplan(n *planNode) {
	m := subplanRef.FindStringSubmatch(n.SubplanName)
	if m == nil || m[1] == "" {
		return
	}
	p.subplans[strings.ToLower(m[1])+" "+m[2]] = n
	for _, param := range initplanParams.FindAllString(n.SubplanName, -1) {
		p.subplans[param] = n
	}
}

// subplansTainted checks the subplans an expression uses. A $n that names
// no InitPlan is a parameter of the statement, whose value the caller sent.
func (p *plan) subplansTainted(expr string) bool {
	for _, m := range subplanRef.FindAllStringSubmatch(expr, -1) {
		ref := "$" + m[3]
		if m[1] != "" {
			ref = strings.ToLower(m[1]) + " " + m[2]
		}
		n, ok := p.subplans[ref]
		switch {
		case !ok && m[1] != "":
			return true // a subplan the plan does not show
		case ok && p.nodeTainted(n):
			return true
		}
	}
	return false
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
func (c *Catalog) PlanTaint(planJSON []byte, st *Statement, cols []int) ([]bool, error) {
	p, err := c.parsePlan(planJSON, st)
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
	set := setNodes[n.NodeType]
	switch {
	case i < len(n.Output):
		if p.exprTainted(n.Output[i]) {
			return true
		}
	case !set || len(n.Output) > 0:
		return true // the plan does not show this column
	}
	if set {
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
	// A masked name counts anywhere (a string such as f_get('users',
	// 'cpf'), an unknown alias) except as a column of a relation the plan
	// shows: that one is decided below by its schema-qualified relation.
	single, isSingle := p.single()
	if len(sc.MatchOutsideRefs(p.fields, p.aliases(), isSingle)) > 0 || len(sc.Match(p.c.Tainted)) > 0 || p.subplansTainted(expr) {
		return true
	}
	if isSingle && p.bareTainted(sc, single) {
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
	if p.setTainted[r.Qualifier] {
		return true
	}
	if rel, ok := p.rels[r.Qualifier]; ok {
		return p.relTainted(rel, r.Name)
	}
	nodes, ok := p.derived[r.Qualifier]
	if !ok {
		return p.membersTainted(r)
	}
	for _, n := range nodes {
		if p.nodeTainted(n) {
			return true
		}
	}
	return false
}

// membersTainted decides a reference to an alias the plan only shows
// expanded (see plan.members); an alias it does not show at all is tainted.
func (p *plan) membersTainted(r guard.Ref) bool {
	rels, ok := p.members[r.Qualifier]
	if !ok {
		return true
	}
	for _, rel := range rels {
		if p.relTainted(rel, r.Name) {
			return true
		}
	}
	return false
}

// relTainted decides a column (or * for the whole row) of a scanned table.
func (p *plan) relTainted(rel relation, column string) bool {
	if column == "*" {
		return len(p.c.relFields(rel.schema, rel.name)) > 0 || p.c.Tainted[key(rel.name)]
	}
	return p.c.Policy.Match(rel.schema, rel.name, column) || p.c.Tainted[key(rel.name)]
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

// PlanMentionsMasked reports whether a relation the plan scans masks one of
// the masked names the statement mentions (see PlanDecidesMentions).
func (c *Catalog) PlanMentionsMasked(planJSON []byte, st *Statement) (bool, error) {
	p, err := c.parsePlan(planJSON, st)
	if err != nil {
		return false, err
	}
	for _, m := range st.Mentions {
		if p.scanned[m] {
			return true, nil
		}
	}
	return false, nil
}

// PlanWriteTaint reports whether a write's plan computes something from
// masked data (a whole row of a marked object, an expression over a masked
// column) that it could store. Bare column outputs are skipped: scans list
// every column of the table they read, whether the write uses it or not.
func (c *Catalog) PlanWriteTaint(planJSON []byte, st *Statement) (bool, error) {
	p, err := c.parsePlan(planJSON, st)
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
