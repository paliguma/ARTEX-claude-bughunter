package llmroute

import "testing"

// Synthetic profiles shaped like the target deployment: a local Qwen on the
// GPU workstation (global active), a Claude subscription, and a profile the
// administrator never classified.
var (
	qwen    = Profile{ID: 1, Name: "qwen4", Format: "openai", Model: "qwen4", Locality: Local, Usable: true}
	claude  = Profile{ID: 2, Name: "Claude-sub-sonnet-5-5", Format: FormatClaudeOAuth, Model: "sonnet", Locality: Remote, Usable: true}
	mystery = Profile{ID: 3, Name: "unclassified", Format: "openai", Model: "x", Locality: Unknown, Usable: true}
	broken  = Profile{ID: 4, Name: "no-key", Format: "openai", Model: "y", Locality: Local, Usable: false}
)

func lookupOf(ps ...Profile) func(int64) (Profile, bool) {
	return func(id int64) (Profile, bool) {
		for _, p := range ps {
			if p.ID == id {
				return p, true
			}
		}
		return Profile{}, false
	}
}

func idp(id int64) *int64 { return &id }

func base(job JobKind) Request {
	g := qwen
	return Request{Job: job, Global: &g, Lookup: lookupOf(qwen, claude, mystery, broken), Policy: Unrestricted,
		SoftQuota: SoftQuota{Threshold: DefaultSoftThreshold, Action: SoftActionLocal}}
}

func TestParse(t *testing.T) {
	if l, err := ParseLocality(""); err != nil || l != Unknown {
		t.Fatalf("empty locality = %q, %v", l, err)
	}
	if _, err := ParseLocality("lan"); err == nil {
		t.Fatal("lan accepted as locality")
	}
	if p, err := ParseScopePolicy(""); err != nil || p != Inherit {
		t.Fatalf("empty scope policy = %q, %v", p, err)
	}
	if _, err := ParseScopePolicy("unrestricted"); err == nil {
		t.Fatal("unrestricted must be a global default only")
	}
	if p, err := ParseDefaultPolicy(""); err != nil || p != Unrestricted {
		t.Fatalf("empty default = %q, %v", p, err)
	}
	if _, err := ParseJob("exploit"); err == nil {
		t.Fatal("unknown job accepted")
	}
	if len(Jobs()) != 11 {
		t.Fatalf("jobs = %d, want 11", len(Jobs()))
	}
	// Documentation review kinds: the remote-capable analyses count toward the
	// remote review concurrency limit; extraction and classification do not.
	for k, review := range map[JobKind]bool{JobDocExtract: false, JobDocClassify: false, JobDiagramVision: true, JobArchitectureReview: true} {
		if _, err := ParseJob(string(k)); err != nil || k.Review() != review {
			t.Fatalf("%s: parse %v review %v", k, err, k.Review())
		}
	}
}

func TestEffectivePrecedence(t *testing.T) {
	cases := []struct {
		task, conv, def, want Policy
	}{
		{Inherit, Inherit, Unrestricted, Unrestricted},
		{Inherit, Inherit, "", Unrestricted},
		{Inherit, Inherit, LocalOnly, LocalOnly},
		{Inherit, RemoteAllowed, LocalOnly, RemoteAllowed},
		{LocalOnly, RemoteAllowed, RemoteAllowed, LocalOnly},
		{RemoteAllowed, LocalOnly, LocalOnly, RemoteAllowed},
	}
	for _, c := range cases {
		if got := Effective(c.task, c.conv, c.def); got != c.want {
			t.Errorf("Effective(%s,%s,%s)=%s want %s", c.task, c.conv, c.def, got, c.want)
		}
	}
}

func TestAllowsData(t *testing.T) {
	if !AllowsData(Unrestricted, Remote) || !AllowsData(RemoteAllowed, Unknown) {
		t.Fatal("only local_only restricts the existing paths")
	}
	if AllowsData(LocalOnly, Remote) || AllowsData(LocalOnly, Unknown) {
		t.Fatal("local_only must refuse remote and unknown")
	}
	if !AllowsData(LocalOnly, Local) {
		t.Fatal("local_only must admit local")
	}
}

func TestRoutineJobsDefaultToLocalGlobal(t *testing.T) {
	for _, job := range []JobKind{JobParse, JobNormalize, JobDedup, JobSummarize} {
		d := Decide(base(job))
		if d.Outcome != Allowed || d.Profile == nil || d.Profile.ID != qwen.ID || d.Source != SourceGlobal {
			t.Fatalf("%s: %+v", job, d)
		}
	}
}

func TestRemoteNeedsBothPermissions(t *testing.T) {
	for _, c := range []struct {
		policy      Policy
		allowRemote bool
		want        Outcome
		reason      string
	}{
		{Unrestricted, true, Fallback, ReasonPolicy},
		{LocalOnly, true, Fallback, ReasonPolicy},
		{RemoteAllowed, false, Fallback, ReasonJobNotEnabled},
		{RemoteAllowed, true, Allowed, ""},
	} {
		r := base(JobReportReview)
		r.Policy = c.policy
		r.Route = Route{Job: JobReportReview, ProfileID: idp(claude.ID), AllowRemote: c.allowRemote}
		d := Decide(r)
		if d.Outcome != c.want || d.Reason != c.reason {
			t.Fatalf("policy=%s allow=%v: %+v", c.policy, c.allowRemote, d)
		}
		if c.want == Fallback && (d.Profile.ID != qwen.ID || d.Candidate.ID != claude.ID) {
			t.Fatalf("fallback must run on local qwen, candidate claude: %+v", d)
		}
	}
}

func TestUnknownLocalityIsNotLocal(t *testing.T) {
	r := base(JobSummarize)
	r.Route = Route{Job: JobSummarize, ProfileID: idp(mystery.ID)}
	if d := Decide(r); d.Outcome != Fallback || d.Profile.ID != qwen.ID {
		t.Fatalf("unknown routed profile must fall back to local: %+v", d)
	}
}

func TestExplicitRequestIsDeniedNotReplaced(t *testing.T) {
	r := base(JobReportReview)
	r.Requested = idp(claude.ID)
	r.Policy = LocalOnly
	d := Decide(r)
	if d.Outcome != Denied || d.Reason != ReasonPolicy || d.Profile != nil || d.Candidate.ID != claude.ID {
		t.Fatalf("explicit remote request under local_only: %+v", d)
	}
	r.Requested = idp(broken.ID)
	if d := Decide(r); d.Outcome != Denied || d.Reason != ReasonProfileUnavailable {
		t.Fatalf("unusable explicit request: %+v", d)
	}
	r.Requested = idp(99)
	if d := Decide(r); d.Outcome != Denied || d.Reason != ReasonProfileUnavailable {
		t.Fatalf("missing explicit request: %+v", d)
	}
}

func TestNoLocalFallbackMeansDeny(t *testing.T) {
	r := base(JobReportReview)
	g := claude // the global profile itself is remote
	r.Global = &g
	if d := Decide(r); d.Outcome != Denied || d.Reason != ReasonPolicy {
		t.Fatalf("remote global without permission must be denied: %+v", d)
	}
	r.Global = nil
	if d := Decide(r); d.Outcome != Denied || d.Reason != ReasonNoProfile {
		t.Fatalf("no global profile: %+v", d)
	}
}

func TestRouteProfileUnavailableFallsBackToGlobal(t *testing.T) {
	r := base(JobDedup)
	r.Route = Route{Job: JobDedup, ProfileID: idp(broken.ID)}
	d := Decide(r)
	if d.Outcome != Fallback || d.Profile.ID != qwen.ID || d.Reason != ReasonRouteUnavailable {
		t.Fatalf("broken route: %+v", d)
	}
}

func remoteReview() Request {
	r := base(JobReportReview)
	r.Policy = RemoteAllowed
	r.Route = Route{Job: JobReportReview, ProfileID: idp(claude.ID), AllowRemote: true}
	return r
}

func TestSoftQuota(t *testing.T) {
	used := func(v float64) func(Profile) (float64, bool) {
		return func(Profile) (float64, bool) { return v, true }
	}
	// Disabled: 85% usage does not matter.
	r := remoteReview()
	r.Usage = used(0.85)
	if d := Decide(r); d.Outcome != Allowed || d.Profile.ID != claude.ID {
		t.Fatalf("soft quota disabled: %+v", d)
	}
	// Enabled, below threshold.
	r.SoftQuota.Enabled = true
	r.Usage = used(0.79)
	if d := Decide(r); d.Outcome != Allowed {
		t.Fatalf("below soft threshold: %+v", d)
	}
	// Enabled, at threshold, action local.
	r.Usage = used(0.80)
	if d := Decide(r); d.Outcome != Fallback || d.Reason != ReasonSoftQuota || d.Profile.ID != qwen.ID {
		t.Fatalf("soft threshold local: %+v", d)
	}
	// Action deny.
	r.SoftQuota.Action = SoftActionDeny
	if d := Decide(r); d.Outcome != Denied || d.Reason != ReasonSoftQuota {
		t.Fatalf("soft threshold deny: %+v", d)
	}
	// Unknown usage never trips the soft threshold.
	r.Usage = func(Profile) (float64, bool) { return 0, false }
	if d := Decide(r); d.Outcome != Allowed {
		t.Fatalf("unknown usage: %+v", d)
	}
}

func TestHardHoldDeniesWithoutMoving(t *testing.T) {
	r := remoteReview()
	r.Hold = func(Profile) (string, bool) { return "held until reset", true }
	d := Decide(r)
	if d.Outcome != Denied || d.Reason != ReasonHardQuota || d.Profile != nil {
		t.Fatalf("hard hold must deny, not fall back: %+v", d)
	}
}

func TestSoftQuotaValidate(t *testing.T) {
	for _, q := range []SoftQuota{
		{Threshold: 0, Action: SoftActionLocal},
		{Threshold: 0.9, Action: SoftActionLocal},
		{Threshold: 0.95, Action: SoftActionLocal},
		{Threshold: 0.8, Action: "queue"},
	} {
		if q.Validate() == nil {
			t.Fatalf("accepted %+v", q)
		}
	}
	if err := (SoftQuota{Threshold: 0.8, Action: SoftActionDeny}).Validate(); err != nil {
		t.Fatal(err)
	}
}
