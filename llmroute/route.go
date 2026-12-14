// Package llmroute decides which LLM profile an offline data-processing or
// reporting job runs on, and whether a profile may receive a task's or a
// conversation's data at all. It is pure logic: no database, no HTTP, no
// provider. The server feeds it the stored settings and acts on the Decision.
//
// Three administrator-controlled inputs drive it:
//
//   - Locality of a profile (local, remote, unknown). Set explicitly by the
//     operator; never inferred from an address. An unset profile is unknown,
//     and unknown is treated like remote wherever data could leave.
//   - Privacy policy of a task or conversation (inherit, local_only,
//     remote_allowed), falling back to a global default (unrestricted,
//     local_only, remote_allowed). unrestricted is the historical behaviour
//     and the default, so existing deployments keep working until the operator
//     opts in.
//   - A route per offline job kind: the profile to use (nil = the global
//     active profile) and whether remote use is enabled for that kind.
//
// Remote use by an offline job always needs two explicit permissions: the
// effective policy must be remote_allowed (unrestricted is not enough) and the
// job's route must have AllowRemote set.
package llmroute

import (
	"fmt"
	"strings"
)

// Locality is where a profile's model runs, as the administrator declared it.
type Locality string

const (
	Local   Locality = "local"
	Remote  Locality = "remote"
	Unknown Locality = "unknown"
)

// ParseLocality accepts local, remote or unknown ("" = unknown).
func ParseLocality(s string) (Locality, error) {
	switch Locality(strings.TrimSpace(s)) {
	case "", Unknown:
		return Unknown, nil
	case Local:
		return Local, nil
	case Remote:
		return Remote, nil
	}
	return "", fmt.Errorf("invalid locality %q (want local, remote or unknown)", s)
}

// Policy is a privacy policy. Inherit and the two explicit values apply to a
// task or a conversation; Unrestricted only to the global default.
type Policy string

const (
	Inherit       Policy = "inherit"
	LocalOnly     Policy = "local_only"
	RemoteAllowed Policy = "remote_allowed"
	Unrestricted  Policy = "unrestricted"
)

// ParseScopePolicy parses a task or conversation policy ("" = inherit).
func ParseScopePolicy(s string) (Policy, error) {
	switch Policy(strings.TrimSpace(s)) {
	case "", Inherit:
		return Inherit, nil
	case LocalOnly:
		return LocalOnly, nil
	case RemoteAllowed:
		return RemoteAllowed, nil
	}
	return "", fmt.Errorf("invalid privacy policy %q (want inherit, local_only or remote_allowed)", s)
}

// ParseDefaultPolicy parses the global default ("" = unrestricted).
func ParseDefaultPolicy(s string) (Policy, error) {
	switch Policy(strings.TrimSpace(s)) {
	case "", Unrestricted:
		return Unrestricted, nil
	case LocalOnly:
		return LocalOnly, nil
	case RemoteAllowed:
		return RemoteAllowed, nil
	}
	return "", fmt.Errorf("invalid default privacy policy %q (want unrestricted, local_only or remote_allowed)", s)
}

// Effective returns the first explicit policy of task, conversation and the
// global default, in that order. The result is never Inherit.
func Effective(task, conversation, def Policy) Policy {
	for _, p := range []Policy{task, conversation} {
		if p == LocalOnly || p == RemoteAllowed {
			return p
		}
	}
	if def == LocalOnly || def == RemoteAllowed {
		return def
	}
	return Unrestricted
}

// AllowsData reports whether a profile of locality l may receive data under
// policy p on the existing (agent binding, task chain, conversation) paths.
// Only local_only restricts them, and it admits nothing but declared-local
// profiles: unknown fails closed.
func AllowsData(p Policy, l Locality) bool {
	return p != LocalOnly || l == Local
}

// JobKind is an offline, tool-less data-processing or reporting job.
type JobKind string

const (
	JobParse            JobKind = "parse"
	JobNormalize        JobKind = "normalize"
	JobDedup            JobKind = "dedup"
	JobSummarize        JobKind = "summarize"
	JobEvidenceAnalysis JobKind = "evidence_analysis"
	JobReportReview     JobKind = "report_review"
	JobReportQA         JobKind = "report_qa"
	// Documentation review (security architecture review of a documentation
	// set uploaded to a conversation).
	JobDocExtract         JobKind = "doc_extract"         // per-document extraction of components, flows, controls
	JobDocClassify        JobKind = "doc_classify"        // document type and security relevance
	JobDiagramVision      JobKind = "diagram_vision"      // visual reading of a rendered diagram
	JobArchitectureReview JobKind = "architecture_review" // cross-document STRIDE / ASVS review
)

// Jobs lists every kind in display order.
func Jobs() []JobKind {
	return []JobKind{JobParse, JobNormalize, JobDedup, JobSummarize, JobEvidenceAnalysis, JobReportReview, JobReportQA,
		JobDocExtract, JobDocClassify, JobDiagramVision, JobArchitectureReview}
}

// ParseJob accepts one of Jobs.
func ParseJob(s string) (JobKind, error) {
	k := JobKind(strings.TrimSpace(s))
	for _, j := range Jobs() {
		if j == k {
			return k, nil
		}
	}
	return "", fmt.Errorf("unknown job kind %q", s)
}

// Review reports whether a kind is analysis or report review: the kinds a
// remote model may be enabled for, and the ones the remote concurrency limit
// counts. Routine kinds (parse, normalize, dedup, summarize) can still be
// routed remotely, but only with the same two explicit permissions.
func (k JobKind) Review() bool {
	return k == JobEvidenceAnalysis || k == JobReportReview || k == JobReportQA ||
		k == JobDiagramVision || k == JobArchitectureReview
}

// FormatClaudeOAuth is the subscription format (agent.FormatClaudeOAuth),
// repeated here so this package stays free of the agent package.
const FormatClaudeOAuth = "claude-oauth"

// Profile is what a decision needs to know about one llm_profiles row.
type Profile struct {
	ID       int64    `json:"id"`
	Name     string   `json:"name"`
	Format   string   `json:"format"`
	Model    string   `json:"model"`
	Locality Locality `json:"locality"`
	// Usable: the profile builds a provider (has its key, valid parameters).
	Usable bool `json:"usable"`
}

// Subscription reports a Claude subscription profile.
func (p Profile) Subscription() bool { return p.Format == FormatClaudeOAuth }

// Route is the stored routing of one job kind.
type Route struct {
	Job         JobKind `json:"job_kind"`
	ProfileID   *int64  `json:"profile_id"`
	AllowRemote bool    `json:"allow_remote"`
}

// Soft quota actions.
const (
	SoftActionLocal = "local" // run the job on the global profile when it is local
	SoftActionDeny  = "deny"  // refuse the job
)

// DefaultSoftThreshold is the suggested soft threshold. It must stay below
// the bridge's hard stop (0.9, agent.ClaudeUsageStop), which is unchanged.
const DefaultSoftThreshold = 0.8

// HardStop mirrors agent.ClaudeUsageStop for validation only.
const HardStop = 0.9

// SoftQuota is the optional early stop for subscription jobs.
type SoftQuota struct {
	Enabled   bool    `json:"enabled"`
	Threshold float64 `json:"threshold"`
	Action    string  `json:"action"`
}

// Validate checks the threshold is a fraction below the hard stop.
func (q SoftQuota) Validate() error {
	if q.Threshold <= 0 || q.Threshold >= HardStop {
		return fmt.Errorf("soft quota threshold must be above 0 and below %.0f%%", HardStop*100)
	}
	if q.Action != SoftActionLocal && q.Action != SoftActionDeny {
		return fmt.Errorf("soft quota action must be %q or %q", SoftActionLocal, SoftActionDeny)
	}
	return nil
}

// Outcome of a decision.
type Outcome string

const (
	Allowed  Outcome = "allowed"  // the candidate profile runs the job
	Fallback Outcome = "fallback" // the local global profile runs it instead
	Denied   Outcome = "denied"   // the job does not run
)

// Sources of the candidate profile.
const (
	SourceRequest = "request" // chosen explicitly for this call
	SourceRoute   = "route"   // the job kind's route
	SourceGlobal  = "global"  // the global active profile
)

// Reason codes. Empty for a plain allow.
const (
	ReasonNoProfile          = "no_profile"
	ReasonProfileUnavailable = "profile_unavailable"
	ReasonRouteUnavailable   = "route_profile_unavailable"
	ReasonPolicy             = "remote_not_permitted_by_policy"
	ReasonJobNotEnabled      = "remote_not_enabled_for_job"
	ReasonSoftQuota          = "soft_quota"
	ReasonHardQuota          = "hard_quota"
)

// Request is everything Decide reads. Lookup, Usage and Hold may be nil.
type Request struct {
	Job       JobKind
	Requested *int64 // explicit per-call profile, takes precedence over the route
	Route     Route
	Policy    Policy   // effective policy (see Effective)
	Global    *Profile // the global active profile, nil when none
	Lookup    func(id int64) (Profile, bool)
	SoftQuota SoftQuota
	// Usage returns the highest window utilisation (0..1) of a subscription
	// profile's login; known=false when no reading exists.
	Usage func(Profile) (used float64, known bool)
	// Hold reports a hard hold (used up, past the 90% stop, extra usage).
	Hold func(Profile) (detail string, held bool)
}

// Decision is the result of Decide.
type Decision struct {
	Job     JobKind  `json:"job_kind"`
	Outcome Outcome  `json:"outcome"`
	Source  string   `json:"source"`
	Policy  Policy   `json:"policy"`
	Profile *Profile `json:"profile,omitempty"` // the profile that runs the job (nil when denied)
	// Candidate is the profile first selected, when it differs from Profile
	// (fallback) or nothing runs (denied).
	Candidate *Profile `json:"candidate,omitempty"`
	Reason    string   `json:"reason,omitempty"`
	Detail    string   `json:"detail,omitempty"`
}

// Runs reports whether the job runs.
func (d Decision) Runs() bool { return d.Outcome != Denied && d.Profile != nil }

// Decide picks the profile for one offline job. An explicitly requested
// profile that is refused is denied rather than replaced, so the caller never
// silently gets a model they did not ask for; a route or global candidate
// that is refused falls back to the global profile when that one is declared
// local and usable.
func Decide(r Request) Decision {
	d := Decision{Job: r.Job, Policy: r.Policy}
	lookup := func(id int64) (Profile, bool) {
		if r.Lookup == nil {
			return Profile{}, false
		}
		return r.Lookup(id)
	}

	var cand Profile
	switch {
	case r.Requested != nil:
		d.Source = SourceRequest
		p, ok := lookup(*r.Requested)
		if !ok || !p.Usable {
			if ok {
				d.Candidate = &p
			}
			return deny(d, ReasonProfileUnavailable, fmt.Sprintf("profile #%d is missing or not usable", *r.Requested))
		}
		cand = p
	case r.Route.ProfileID != nil:
		d.Source = SourceRoute
		p, ok := lookup(*r.Route.ProfileID)
		if ok && p.Usable {
			cand = p
			break
		}
		// A route pointing at a deleted or broken profile falls back to the
		// global profile, which then passes the same checks.
		if r.Global == nil || !r.Global.Usable {
			return deny(d, ReasonRouteUnavailable, "the routed profile is not usable and there is no usable global profile")
		}
		d.Source = SourceGlobal
		d.Reason = ReasonRouteUnavailable
		cand = *r.Global
	default:
		d.Source = SourceGlobal
		if r.Global == nil || !r.Global.Usable {
			return deny(d, ReasonNoProfile, "no usable global LLM profile")
		}
		cand = *r.Global
	}

	if cand.Locality != Local {
		reason := ""
		switch {
		case r.Policy != RemoteAllowed:
			reason = ReasonPolicy
		case !r.Route.AllowRemote:
			reason = ReasonJobNotEnabled
		}
		if reason != "" {
			detail := fmt.Sprintf("profile %q is %s; remote use needs policy remote_allowed (now %s) and remote enabled for job %s", cand.Name, cand.Locality, r.Policy, r.Job)
			return fallbackOrDeny(d, r, cand, reason, detail)
		}
	}

	if cand.Subscription() {
		if r.Hold != nil {
			if detail, held := r.Hold(cand); held {
				// The subscription's own rule stands: held work waits, it does
				// not move to another profile.
				d.Candidate = &cand
				return deny(d, ReasonHardQuota, detail)
			}
		}
		if r.SoftQuota.Enabled && r.Usage != nil {
			if used, known := r.Usage(cand); known && used >= r.SoftQuota.Threshold {
				detail := fmt.Sprintf("subscription at %.0f%% of a usage window, soft threshold %.0f%%", used*100, r.SoftQuota.Threshold*100)
				if r.SoftQuota.Action == SoftActionDeny {
					d.Candidate = &cand
					return deny(d, ReasonSoftQuota, detail)
				}
				return fallbackOrDeny(d, r, cand, ReasonSoftQuota, detail)
			}
		}
	}

	d.Outcome = Allowed
	if d.Reason == ReasonRouteUnavailable {
		d.Outcome = Fallback // the route's own profile could not be used
		d.Detail = "the routed profile is not usable; running on the global profile"
	}
	d.Profile = &cand
	return d
}

func deny(d Decision, reason, detail string) Decision {
	d.Outcome = Denied
	d.Profile = nil
	d.Reason = reason
	d.Detail = detail
	return d
}

// fallbackOrDeny moves a refused candidate to the global profile when that is
// a different, usable, declared-local profile, and the candidate was not
// requested explicitly. Moving data to a local model never widens exposure.
func fallbackOrDeny(d Decision, r Request, cand Profile, reason, detail string) Decision {
	d.Candidate = &cand
	g := r.Global
	if d.Source != SourceRequest && g != nil && g.Usable && g.Locality == Local && g.ID != cand.ID {
		gp := *g
		d.Outcome = Fallback
		d.Profile = &gp
		d.Reason = reason
		d.Detail = detail + "; running on the local global profile instead"
		return d
	}
	return deny(d, reason, detail)
}
