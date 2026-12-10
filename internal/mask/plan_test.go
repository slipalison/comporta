package mask

import (
	"os"
	"testing"

	"github.com/slipalison/comporta/internal/model"
)

// The plans in testdata are PostgreSQL 17's EXPLAIN (VERBOSE, FORMAT JSON)
// of the statements below, on the schema of TestLiveMaskPostgres.
func pgPlanCatalog() *Catalog {
	c := BuildCatalog(model.Postgres, usersPolicy(), []Object{view("v_users", "SELECT id, name, cpf AS doc FROM users")})
	return c.WithDerived([]Rule{{Table: "v_users", Field: "doc"}})
}

func readPlan(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPlanTaint(t *testing.T) {
	c := pgPlanCatalog()
	cases := []struct {
		plan, sql string
		want      bool
	}{
		{"upper", "SELECT upper(name) AS x FROM users", false},
		{"count", "SELECT count(*) FROM users", false},
		{"row_to_json", "SELECT row_to_json(u) FROM users u", true},
		{"cte_names", "WITH c AS (SELECT id, name FROM users) SELECT row_to_json(c) FROM c", false},
		{"view_row", "SELECT row_to_json(v) FROM v_users v", true},
		{"subquery", "SELECT x FROM (SELECT upper(name) AS x FROM users OFFSET 0) t", false},
		{"lateral", "SELECT k.value FROM users u, LATERAL jsonb_each_text(to_jsonb(u)) k", true},
		{"union_upper", "SELECT upper(name) FROM users UNION ALL SELECT upper(c) FROM (SELECT * FROM v_users OFFSET 0) s(a, b, c)", true},
		// Regression: (SubPlan 1) shows no reference; the subplan has to be read.
		{"subplan", "SELECT (SELECT row_to_json(u2) FROM users u2 WHERE u2.id = u.id) AS j FROM users u", true},
		{"initplan", "SELECT (SELECT max(name) FROM users) AS m", false},
		// users has an inheritance child (users_old): its scans are users_1,
		// users_2..., and the nodes above print the parent's alias.
		{"inh_upper", "SELECT upper(name) FROM users ORDER BY 1", false},
		{"inh_count", "SELECT count(*) FROM users WHERE cpf IS NULL", false},
		// Regression: above a UNION, users.name stands for the arms' first
		// column, cpf in the second arm.
		{"inh_union", "SELECT x FROM (SELECT name AS x FROM users UNION SELECT cpf FROM users) s", true},
		{"inh_union_all", "SELECT x FROM (SELECT name AS x FROM users UNION ALL SELECT cpf FROM users) s", true},
	}
	for _, tc := range cases {
		_, sc := scanOf(t, model.Postgres, tc.sql)
		got, err := c.PlanTaint(readPlan(t, tc.plan), c.Analyze(sc), []int{0})
		if err != nil || got[0] != tc.want {
			t.Errorf("%s: tainted=%v err=%v, want %v", tc.plan, got, err, tc.want)
		}
	}
	_, sc := scanOf(t, model.Postgres, "SELECT 1")
	if got, _ := c.PlanTaint(readPlan(t, "upper"), c.Analyze(sc), []int{3}); !got[0] {
		t.Error("a column the plan does not show must count as tainted")
	}
	if _, err := c.PlanTaint([]byte("[]"), c.Analyze(sc), []int{0}); err == nil {
		t.Error("an empty plan is an error")
	}
}

func TestPlanWriteTaint(t *testing.T) {
	c := pgPlanCatalog()
	for plan, want := range map[string]bool{"write_row": true, "write_count": false, "write_names": false} {
		_, sc := scanOf(t, model.Postgres, "UPDATE orders SET note = 'x'")
		got, err := c.PlanWriteTaint(readPlan(t, plan), c.Analyze(sc))
		if err != nil || got != want {
			t.Errorf("%s: tainted=%v err=%v, want %v", plan, got, err, want)
		}
	}
}
