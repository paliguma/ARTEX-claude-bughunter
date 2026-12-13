package llmrec

import (
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	"github.com/google/uuid"
)

func TestWithRouteZeroLeavesContext(t *testing.T) {
	ctx := t.Context()
	if WithRoute(ctx, db.LLMRouteTag{}) != ctx {
		t.Fatal("a zero tag must not wrap the context")
	}
	if !RouteFrom(nil).IsZero() || !RouteFrom(ctx).IsZero() { //nolint:staticcheck // nil ctx is part of the contract
		t.Fatal("untagged context must read as zero")
	}
	tag := db.LLMRouteTag{Job: "report_review", Source: "route", Locality: "remote", DecisionID: 3}
	if got := RouteFrom(WithRoute(ctx, tag)); got != tag {
		t.Fatalf("RouteFrom = %+v, want %+v", got, tag)
	}
}

// A routed call writes its tag to both the usage ledger and the record; an
// untagged call through the same recorder writes neither.
func TestRouteTagReachesLedgerAndRecord(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer pg.Close()
	for _, ensure := range []func() error{pg.EnsureLLMUsageTable, pg.EnsureLLMRecordsTable, pg.EnsureLLMRoutingColumns} {
		if err := ensure(); err != nil {
			t.Fatal(err)
		}
	}
	profile := "route-tag-" + uuid.NewString()
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM llm_usage WHERE profile_name=$1`, profile)
		_, _ = pg.Exec(`DELETE FROM llm_records WHERE profile_name=$1`, profile)
	})
	rec := Wrap(completeProvider{}, pg, "synthetic-model", profile, "", "", func() bool { return true })
	tag := db.LLMRouteTag{Job: "summarize", Source: "global", Locality: "local", DecisionID: 11}

	if _, _, _, err := rec.Complete(WithRoute(t.Context(), tag), llm.CompletionRequest{}); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := rec.Complete(t.Context(), llm.CompletionRequest{}); err != nil {
		t.Fatal(err)
	}
	var tagged, untagged int
	if err := pg.QueryRow(`SELECT COUNT(*) FILTER (WHERE route_job='summarize' AND route_source='global' AND route_locality='local' AND route_decision_id=11),
       COUNT(*) FILTER (WHERE route_job IS NULL AND route_source IS NULL)
FROM llm_usage WHERE profile_name=$1`, profile).Scan(&tagged, &untagged); err != nil {
		t.Fatal(err)
	}
	if tagged != 1 || untagged != 1 {
		t.Fatalf("usage tagged=%d untagged=%d, want 1/1", tagged, untagged)
	}
	if err := pg.QueryRow(`SELECT COUNT(*) FILTER (WHERE route_job='summarize' AND route_decision_id=11),
       COUNT(*) FILTER (WHERE route_job IS NULL)
FROM llm_records WHERE profile_name=$1`, profile).Scan(&tagged, &untagged); err != nil {
		t.Fatal(err)
	}
	if tagged != 1 || untagged != 1 {
		t.Fatalf("records tagged=%d untagged=%d, want 1/1", tagged, untagged)
	}
}
