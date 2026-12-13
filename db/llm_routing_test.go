package db

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

func openRoutingTestDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func TestProfileLocalityRoundTrip(t *testing.T) {
	d := openRoutingTestDB(t)
	id, err := d.SaveProfile(&LLMProfile{Name: fmt.Sprintf("t-locality-%d", time.Now().UnixNano()), Format: "openai", Model: "synthetic", APIKey: "synthetic-key", Streaming: true})
	if err != nil {
		t.Fatal(err)
	}
	defer deleteTestProfile(t, d, id)

	if l, err := d.ProfileLocality(id); err != nil || l != "unknown" {
		t.Fatalf("default locality = %q, %v", l, err)
	}
	if err := d.SetProfileLocality(id, "local"); err != nil {
		t.Fatal(err)
	}
	all, err := d.ProfileLocalities()
	if err != nil || all[id] != "local" {
		t.Fatalf("localities = %v, %v", all, err)
	}
	if err := d.SetProfileLocality(id, "remote"); err != nil {
		t.Fatal(err)
	}
	if l, _ := d.ProfileLocality(id); l != "remote" {
		t.Fatalf("updated locality = %q", l)
	}
	if err := d.SetProfileLocality(id, "unknown"); err != nil {
		t.Fatal(err)
	}
	if all, _ := d.ProfileLocalities(); all[id] != "" {
		t.Fatalf("unknown must delete the row: %v", all)
	}
	if _, err := d.Exec(`INSERT INTO llm_profile_locality(profile_id, locality) VALUES ($1,'lan')`, id); err == nil {
		t.Fatal("CHECK constraint accepted an invalid locality")
	}
	if err := d.SetProfileLocality(-1, "local"); !errors.Is(err, ErrLLMProfileNotFound) {
		t.Fatalf("missing profile: %v", err)
	}
	// Deleting the profile removes its locality (ON DELETE CASCADE).
	if err := d.SetProfileLocality(id, "local"); err != nil {
		t.Fatal(err)
	}
	deleteTestProfile(t, d, id)
	var n int
	if err := d.QueryRow(`SELECT COUNT(*) FROM llm_profile_locality WHERE profile_id=$1`, id).Scan(&n); err != nil || n != 0 {
		t.Fatalf("locality row survived profile deletion: n=%d err=%v", n, err)
	}
}

func TestTaskAndConversationPrivacy(t *testing.T) {
	d := openRoutingTestDB(t)
	task, err := d.CreateTask("synthetic routing task", "", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID) //nolint:errcheck
	conv, err := d.CreateConversation("mainagent", "synthetic routing conversation", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteConversation(conv.ID) //nolint:errcheck

	if p, err := d.TaskLLMPrivacy(task.ID); err != nil || p != "" {
		t.Fatalf("default task policy = %q, %v", p, err)
	}
	if err := d.SetTaskLLMPrivacy(task.ID, "local_only"); err != nil {
		t.Fatal(err)
	}
	if p, _ := d.TaskLLMPrivacy(task.ID); p != "local_only" {
		t.Fatalf("task policy = %q", p)
	}
	if err := d.SetTaskLLMPrivacy(task.ID, "inherit"); err != nil {
		t.Fatal(err)
	}
	if p, _ := d.TaskLLMPrivacy(task.ID); p != "" {
		t.Fatalf("inherit must clear: %q", p)
	}
	if err := d.SetTaskLLMPrivacy(task.ID, "everything"); err == nil {
		t.Fatal("CHECK constraint accepted an invalid task policy")
	}

	if err := d.SetConversationLLMPrivacy(conv.ID, "remote_allowed"); err != nil {
		t.Fatal(err)
	}
	if p, _ := d.ConversationLLMPrivacy(conv.ID); p != "remote_allowed" {
		t.Fatalf("conversation policy = %q", p)
	}
	if err := d.DeleteConversation(conv.ID); err != nil {
		t.Fatal(err)
	}
	if p, _ := d.ConversationLLMPrivacy(conv.ID); p != "" {
		t.Fatalf("conversation policy survived deletion: %q", p)
	}
}

func TestJobRoutesAndDecisions(t *testing.T) {
	d := openRoutingTestDB(t)
	id, err := d.SaveProfile(&LLMProfile{Name: fmt.Sprintf("t-route-%d", time.Now().UnixNano()), Format: "openai", Model: "synthetic", APIKey: "synthetic-key", Streaming: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM llm_job_routes WHERE job_kind IN ('report_review','dedup')`)
	})
	if err := d.SaveLLMJobRoutes([]LLMJobRoute{{Job: "report_review", ProfileID: &id, AllowRemote: true}, {Job: "dedup"}}); err != nil {
		t.Fatal(err)
	}
	routes, err := d.LLMJobRoutes()
	if err != nil {
		t.Fatal(err)
	}
	if r := routes["report_review"]; r.ProfileID == nil || *r.ProfileID != id || !r.AllowRemote {
		t.Fatalf("report_review route = %+v", r)
	}
	if r := routes["dedup"]; r.ProfileID != nil || r.AllowRemote {
		t.Fatalf("dedup route = %+v", r)
	}
	if err := d.SaveLLMJobRoutes([]LLMJobRoute{{Job: "pentest"}}); err == nil {
		t.Fatal("CHECK constraint accepted an unknown job kind")
	}
	// Deleting the profile leaves the route on the global profile.
	deleteTestProfile(t, d, id)
	routes, _ = d.LLMJobRoutes()
	if r := routes["report_review"]; r.ProfileID != nil {
		t.Fatalf("route kept a deleted profile: %+v", r)
	}

	decID, err := d.InsertLLMRouteDecision(&LLMRouteDecision{Job: "report_review", Outcome: "denied", Source: "route", Policy: "local_only", Reason: "remote_not_permitted_by_policy", Detail: "synthetic", TaskID: "42", CandidateID: id, CandidateName: "synthetic"})
	if err != nil || decID == 0 {
		t.Fatalf("insert decision: %d %v", decID, err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM llm_route_decisions WHERE id=$1`, decID) })
	list, err := d.ListLLMRouteDecisions(10)
	if err != nil || len(list) == 0 || list[0].ID != decID || list[0].TaskID != "42" || list[0].Outcome != "denied" {
		t.Fatalf("list = %+v, %v", list, err)
	}
	if _, err := d.InsertLLMRouteDecision(&LLMRouteDecision{Job: "parse", Outcome: "maybe"}); err == nil {
		t.Fatal("CHECK constraint accepted an invalid outcome")
	}
}

func TestUsageRouteTag(t *testing.T) {
	d := openRoutingTestDB(t)
	if err := d.EnsureLLMRoutingColumns(); err != nil {
		t.Fatal(err)
	}
	task := fmt.Sprintf("route-usage-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, task)
		_, _ = d.Exec(`DELETE FROM llm_records WHERE task_id=$1`, task)
	})
	since := time.Now().Add(-time.Minute)
	// Untagged row: the historical statement.
	if err := d.InsertLLMUsage(&LLMUsage{TaskID: task, Model: "m", InputTokens: 5, Status: "ok"}); err != nil {
		t.Fatal(err)
	}
	tag := LLMRouteTag{Job: "summarize", Source: "global", Locality: "local", DecisionID: 7}
	if err := d.InsertLLMUsage(&LLMUsage{TaskID: task, Model: "m", InputTokens: 10, OutputTokens: 3, Status: "ok", Route: tag}); err != nil {
		t.Fatal(err)
	}
	if err := d.InsertLLMRecord(&LLMRecord{TaskID: task, Model: "m", Status: "ok", Route: tag}); err != nil {
		t.Fatal(err)
	}
	var job, loc string
	var dec int64
	if err := d.QueryRow(`SELECT route_job, route_locality, route_decision_id FROM llm_records WHERE task_id=$1`, task).Scan(&job, &loc, &dec); err != nil {
		t.Fatal(err)
	}
	if job != "summarize" || loc != "local" || dec != 7 {
		t.Fatalf("record tag = %s %s %d", job, loc, dec)
	}
	var untagged int
	if err := d.QueryRow(`SELECT COUNT(*) FROM llm_usage WHERE task_id=$1 AND route_job IS NULL AND route_source IS NULL`, task).Scan(&untagged); err != nil || untagged != 1 {
		t.Fatalf("untagged rows = %d, %v", untagged, err)
	}
	usage, err := d.LLMRouteUsageSince(since)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, u := range usage {
		if u.Job == "summarize" && u.Source == "global" && u.Locality == "local" && u.InputTokens >= 10 {
			found = true
		}
	}
	if !found {
		t.Fatalf("route usage missing the tagged row: %+v", usage)
	}
}
