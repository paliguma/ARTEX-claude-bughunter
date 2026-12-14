package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/attachproc"
	"github.com/Autumn-27/artex/llmroute"
	actool "github.com/Autumn-27/norma/tool"
)

// Coverage-tracked map-reduce over a documentation set (security_review).
//
// Map: every section of every Markdown file in scope, and every diagram, is
// analyzed by doc_extract in units small enough that the answer fits the
// output cap (a long section is split by lines; nothing is clipped). A unit
// whose answer is cut is split in two and analyzed again; one that cannot be
// split keeps the complete items of its cut answer and is marked partial.
// Each unit's structured result is stored in analysis/units/<key>.json, keyed
// by content (file path, section hashes and line offsets, prompt version), so
// a later run or a resumed one never analyzes a correctly processed section
// again, whatever model the router picks then.
//
// Reduce: code merges the unit results of a document (document report) and
// of all documents (set model); architecture_review then reviews the set.
//
// Coverage: coverage.json in the set records, per document, its status
// (pending, processing, completed, partial, failed, skipped), sections
// analyzed out of all, models, time, tokens and the reason of a failure or
// skip; the report states the real scope from it. The run works in the
// background inside this server process, so a long Full Coverage review is
// not cut by the chat turn's time budget; review_status shows progress and
// review_resume continues an interrupted run or retries failed units only.

const (
	covFile          = "coverage.json"
	covUnitsDir      = "units"
	covDocsDir       = "documents"
	covUnitBytes     = 12 << 10 // map input per call; the answer must fit llmJobDocOutputTokens
	covMinUnitBytes  = 3 << 10
	covMinSplitLines = 8
	covMaxSplitDepth = 5
	covMaxUnits      = 6000
	covQuickDefault  = 48
	covWaitDefault   = 4 * time.Minute
	covWaitMax       = 15 * time.Minute
	covVisionMax     = 200
	covLedgerVersion = 1

	stPending    = "pending"
	stProcessing = "processing"
	stCompleted  = "completed"
	stPartial    = "partial"
	stFailed     = "failed"
	stSkipped    = "skipped"

	modeQuick    = "quick"
	modeTargeted = "targeted"
	modeFull     = "full"
)

// covPromptVersion changes the unit keys when the extraction request changes.
func covPromptVersion() string {
	h := sha256.Sum256([]byte("cov-v1\x00" + extractSchema))
	return hex.EncodeToString(h[:8])
}

type covUnit struct {
	ID         string   `json:"id"`
	Key        string   `json:"key"`
	Refs       []string `json:"refs"`
	FromLine   int      `json:"from_line,omitempty"`
	ToLine     int      `json:"to_line,omitempty"`
	Bytes      int      `json:"bytes"`
	Status     string   `json:"status"`
	Reason     string   `json:"reason,omitempty"`
	Model      string   `json:"model,omitempty"`
	DecisionID int64    `json:"decision_id,omitempty"`
	InTokens   int      `json:"input_tokens,omitempty"`
	OutTokens  int      `json:"output_tokens,omitempty"`
	ElapsedMS  int64    `json:"elapsed_ms,omitempty"`
	Calls      int      `json:"model_calls,omitempty"`
	Reused     bool     `json:"reused,omitempty"`
	Parts      int      `json:"parts,omitempty"` // analyzed as this many parts after a cut answer
}

type covDoc struct {
	Path            string         `json:"path"`
	Kind            string         `json:"kind"`
	SHA256          string         `json:"sha256,omitempty"`
	Sensitive       bool           `json:"sensitive,omitempty"`
	Status          string         `json:"status"`
	Reason          string         `json:"reason,omitempty"`
	SectionsTotal   int            `json:"sections_total"`
	SectionsDone    int            `json:"sections_analyzed"`
	SectionsPartial int            `json:"sections_partial,omitempty"`
	Units           []*covUnit     `json:"units,omitempty"`
	Models          []string       `json:"models,omitempty"`
	InTokens        int            `json:"input_tokens,omitempty"`
	OutTokens       int            `json:"output_tokens,omitempty"`
	ElapsedMS       int64          `json:"elapsed_ms,omitempty"`
	Vision          string         `json:"vision,omitempty"`
	Limited         string         `json:"limited,omitempty"` // why a quick review analyzed only part of it
	Found           map[string]int `json:"found,omitempty"`
	Report          string         `json:"report,omitempty"`
}

type covStage struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
	Calls  int    `json:"model_calls,omitempty"`
}

type covOptions struct {
	Vision        bool     `json:"vision,omitempty"`
	QualityReview bool     `json:"quality_review,omitempty"`
	Classify      bool     `json:"classify"`
	Language      string   `json:"language"`
	MaxUnits      int      `json:"max_units,omitempty"`
	Paths         []string `json:"paths,omitempty"`
	RetryPartial  bool     `json:"retry_partial,omitempty"`
}

type covLedger struct {
	Version   int         `json:"version"`
	RunID     string      `json:"run_id"`
	Mode      string      `json:"mode"`
	Options   covOptions  `json:"options"`
	State     string      `json:"state"` // running | completed | cancelled | interrupted | failed
	Complete  bool        `json:"coverage_complete"`
	Started   time.Time   `json:"started"`
	Updated   time.Time   `json:"updated"`
	Finished  *time.Time  `json:"finished,omitempty"`
	Docs      []*covDoc   `json:"documents"`
	Stages    []*covStage `json:"stages"`
	Units     int         `json:"units_total"`
	Calls     int         `json:"model_calls"`
	Reused    int         `json:"units_reused"`
	InTokens  int         `json:"input_tokens"`
	OutTokens int         `json:"output_tokens"`
	Report    string      `json:"report,omitempty"`
	Error     string      `json:"error,omitempty"`
	Notes     []string    `json:"notes,omitempty"`
}

// covResult is the stored structured output of one unit.
type covResult struct {
	Key        string            `json:"key"`
	Split      bool              `json:"split,omitempty"` // the answer was cut: analyzed as two halves
	Partial    bool              `json:"partial,omitempty"`
	Reason     string            `json:"reason,omitempty"`
	Model      string            `json:"model,omitempty"`
	DecisionID int64             `json:"decision_id,omitempty"`
	Anchors    map[string]string `json:"anchors,omitempty"` // ref at analysis time -> path|sha
	Extraction extraction        `json:"extraction"`
	InTokens   int               `json:"input_tokens,omitempty"`
	OutTokens  int               `json:"output_tokens,omitempty"`
	ElapsedMS  int64             `json:"elapsed_ms,omitempty"`
	At         time.Time         `json:"at"`
}

// ---- background jobs ------------------------------------------------------------------

type reviewJob struct {
	mu       sync.Mutex
	snapshot []byte
	cancel   context.CancelFunc
	userStop bool
	done     chan struct{}
	result   actool.Result
}

var reviewJobs sync.Map // "conv/name" -> *reviewJob

func reviewJobKey(convID int64, name string) string { return fmt.Sprintf("%d/%s", convID, name) }

func runningReviewJob(convID int64, name string) *reviewJob {
	if v, ok := reviewJobs.Load(reviewJobKey(convID, name)); ok {
		j := v.(*reviewJob)
		select {
		case <-j.done:
			return nil
		default:
			return j
		}
	}
	return nil
}

func (j *reviewJob) ledger() *covLedger {
	j.mu.Lock()
	b := j.snapshot
	j.mu.Unlock()
	var l covLedger
	if json.Unmarshal(b, &l) != nil {
		return nil
	}
	return &l
}

// ---- pieces and units -------------------------------------------------------------------

type covPiece struct {
	ref    string
	anchor string // path|section sha (Markdown) or path|file sha (diagram)
	rel    string // line offsets inside the section, for the key
	head   string
	from   int
	lines  []string
	text   string // complete text of a diagram piece
}

func (p covPiece) render() string {
	if p.text != "" {
		return p.text
	}
	return p.head + "\n" + numbered(strings.Join(p.lines, "\n"), p.from)
}

func (p covPiece) size() int {
	if p.text != "" {
		return len(p.text)
	}
	n := len(p.head) + 1
	for _, l := range p.lines {
		n += len(l) + 8
	}
	return n
}

type covPlanUnit struct {
	doc       *covDoc
	file      *attachproc.DocFile
	pieces    []covPiece
	sensitive bool
}

func (u *covPlanUnit) text() string {
	parts := make([]string, 0, len(u.pieces))
	for _, p := range u.pieces {
		parts = append(parts, p.render())
	}
	return strings.Join(parts, "\n")
}

func (u *covPlanUnit) key() string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\x00%s\x00", covPromptVersion(), u.file.Path)
	for _, p := range u.pieces {
		fmt.Fprintf(h, "%s\x00%s\x00", p.anchor, p.rel)
		if p.text == "" {
			ph := sha256.Sum256([]byte(strings.Join(p.lines, "\n")))
			h.Write(ph[:])
		} else {
			ph := sha256.Sum256([]byte(p.text))
			h.Write(ph[:])
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (u *covPlanUnit) refs() []string {
	var out []string
	seen := map[string]bool{}
	for _, p := range u.pieces {
		if !seen[p.ref] {
			seen[p.ref] = true
			out = append(out, p.ref)
		}
	}
	return out
}

func (u *covPlanUnit) lineRange() (int, int) {
	from, to := 0, 0
	for _, p := range u.pieces {
		if p.text != "" || len(p.lines) == 0 {
			continue
		}
		if from == 0 || p.from < from {
			from = p.from
		}
		if e := p.from + len(p.lines) - 1; e > to {
			to = e
		}
	}
	return from, to
}

// split halves a unit: by pieces, or a single long piece by lines (at a blank
// line near the middle when there is one). nil when it cannot be split.
func (u *covPlanUnit) split() []*covPlanUnit {
	mk := func(ps []covPiece) *covPlanUnit {
		return &covPlanUnit{doc: u.doc, file: u.file, pieces: ps, sensitive: u.sensitive}
	}
	if len(u.pieces) >= 2 {
		h := len(u.pieces) / 2
		return []*covPlanUnit{mk(append([]covPiece{}, u.pieces[:h]...)), mk(append([]covPiece{}, u.pieces[h:]...))}
	}
	if len(u.pieces) != 1 || u.pieces[0].text != "" || len(u.pieces[0].lines) < covMinSplitLines {
		return nil
	}
	a, b := splitPiece(u.pieces[0])
	return []*covPlanUnit{mk([]covPiece{a}), mk([]covPiece{b})}
}

func splitPiece(p covPiece) (covPiece, covPiece) {
	n := len(p.lines)
	cut := n / 2
	for d := 0; d < n/4; d++ {
		if c := n/2 + d; c < n && strings.TrimSpace(p.lines[c]) == "" {
			cut = c
			break
		}
		if c := n/2 - d; c > 0 && strings.TrimSpace(p.lines[c]) == "" {
			cut = c
			break
		}
	}
	part := func(from int, lines []string) covPiece {
		q := p
		q.from, q.lines = from, lines
		q.head = pieceHead(p.head, from, from+len(lines)-1)
		q.rel = fmt.Sprintf("%s/%d+%d", p.rel, from-p.from, len(lines))
		return q
	}
	return part(p.from, p.lines[:cut]), part(p.from+cut, p.lines[cut:])
}

// pieceHead rewrites the line range of a piece header "[S1] f#L1-L9 (§ x)".
func pieceHead(head string, from, to int) string {
	i := strings.Index(head, "#L")
	if i < 0 {
		return head
	}
	j := strings.Index(head[i:], " ")
	rest := ""
	if j >= 0 {
		rest = head[i+j:]
	}
	return fmt.Sprintf("%s#L%d-L%d%s", head[:i], from, to, rest)
}

// planFile cuts one file into units of at most budget bytes.
func (rr *reviewRun) planFile(f *attachproc.DocFile, doc *covDoc, budget int) []*covPlanUnit {
	sens := len(f.Sensitive) > 0
	if f.Kind == attachproc.DocSVG {
		return []*covPlanUnit{{doc: doc, file: f, sensitive: sens, pieces: []covPiece{{ref: f.DiagramID, anchor: f.Path + "|" + f.SHA256,
			rel: fmt.Sprintf("idx%d", attachproc.IndexVersion), text: diagramText(f, budget)}}}}
	}
	var pieces []covPiece
	for i := range f.Sections {
		sec := &f.Sections[i]
		if sec.DupOf != "" {
			continue
		}
		t, err := rr.dt.section(f, sec)
		if err == nil && strings.TrimSpace(t) == "" {
			rr.emptyRefs[sec.Ref] = true // nothing to analyze: covered
			continue
		}
		if err != nil {
			continue
		}
		lines := strings.Split(strings.TrimRight(t, "\n"), "\n")
		base := covPiece{ref: sec.Ref, anchor: f.Path + "|" + sec.SHA256, rel: "all", from: sec.StartLine, lines: lines,
			head: fmt.Sprintf("[%s] %s#L%d-L%d (§ %s)", sec.Ref, f.Path, sec.StartLine, sec.StartLine+len(lines)-1, strings.Join(sec.Path, " > "))}
		queue := []covPiece{base}
		for len(queue) > 0 {
			p := queue[0]
			queue = queue[1:]
			if p.size() <= budget || len(p.lines) < 2 {
				pieces = append(pieces, p)
				continue
			}
			a, b := splitPiece(p)
			queue = append([]covPiece{a, b}, queue...)
		}
	}
	var units []*covPlanUnit
	var cur *covPlanUnit
	size := 0
	for _, p := range pieces {
		if cur == nil || size+p.size() > budget {
			cur = &covPlanUnit{doc: doc, file: f, sensitive: sens}
			units = append(units, cur)
			size = 0
		}
		cur.pieces = append(cur.pieces, p)
		size += p.size() + 1
	}
	return units
}

// ---- ledger ---------------------------------------------------------------------------

func (rr *reviewRun) saveLedger() {
	if rr.cov == nil {
		return
	}
	rr.covMu.Lock()
	rr.cov.Updated = time.Now().UTC()
	b, err := json.MarshalIndent(rr.cov, "", " ")
	rr.covMu.Unlock()
	if err != nil {
		return
	}
	if rr.job != nil {
		rr.job.mu.Lock()
		rr.job.snapshot = b
		rr.job.mu.Unlock()
	}
	_ = writeRootFile(rr.set, covFile, b)
}

func readLedger(set *os.Root) (*covLedger, error) {
	f, err := set.Open(covFile)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var l covLedger
	if err := json.NewDecoder(io.LimitReader(f, 64<<20)).Decode(&l); err != nil {
		return nil, err
	}
	if l.Version != covLedgerVersion {
		return nil, errors.New("coverage record of another version")
	}
	return &l, nil
}

func (rr *reviewRun) stage(name string) *covStage {
	rr.covMu.Lock()
	defer rr.covMu.Unlock()
	for _, s := range rr.cov.Stages {
		if s.Name == name {
			return s
		}
	}
	s := &covStage{Name: name, Status: stPending}
	rr.cov.Stages = append(rr.cov.Stages, s)
	return s
}

func (rr *reviewRun) setStage(name, status, reason string, calls int) {
	s := rr.stage(name)
	rr.covMu.Lock()
	s.Status, s.Reason, s.Calls = status, reason, s.Calls+calls
	rr.covMu.Unlock()
	rr.saveLedger()
}

// ---- unit results ------------------------------------------------------------------------

func (rr *reviewRun) unitsRoot() *os.Root {
	if rr.units != nil || rr.runner.cache == nil {
		return rr.units
	}
	r, err := subRoot(rr.runner.cache, covUnitsDir)
	if err == nil {
		rr.units = r
	}
	return rr.units
}

func (rr *reviewRun) loadResult(key string) (*covResult, bool) {
	root := rr.unitsRoot()
	if root == nil {
		return nil, false
	}
	f, err := root.Open(key + ".json")
	if err != nil {
		return nil, false
	}
	defer f.Close()
	var r covResult
	if json.NewDecoder(io.LimitReader(f, 8<<20)).Decode(&r) != nil || r.Key != key {
		return nil, false
	}
	return &r, true
}

func (rr *reviewRun) saveResult(r *covResult) {
	if root := rr.unitsRoot(); root != nil {
		if b, err := json.Marshal(r); err == nil {
			_ = writeRootFile(root, r.Key+".json", b)
		}
	}
}

// remap rewrites the refs of a stored result to the refs of the current
// index (they shift when files are added before this one).
func (rr *reviewRun) remap(r *covResult) extraction {
	e := r.Extraction
	if len(r.Anchors) == 0 {
		return e
	}
	m := map[string]string{}
	for old, anchor := range r.Anchors {
		if cur, ok := rr.anchorRef[anchor]; ok && cur != old {
			m[old] = cur
		}
	}
	if len(m) == 0 {
		return e
	}
	fix := func(items []exItem) []exItem {
		out := make([]exItem, len(items))
		for i, it := range items {
			var refs flexList
			for _, ref := range it.Refs {
				refs = append(refs, refTokenRE.ReplaceAllStringFunc(ref, func(t string) string {
					if n, ok := m[t]; ok {
						return n
					}
					return t
				}))
			}
			it.Refs = refs
			out[i] = it
		}
		return out
	}
	e.Components, e.DataFlows, e.TrustBoundaries = fix(e.Components), fix(e.DataFlows), fix(e.TrustBoundaries)
	e.Authentication, e.Authorization, e.Controls = fix(e.Authentication), fix(e.Authorization), fix(e.Controls)
	e.DataStores, e.External, e.Gaps = fix(e.DataStores), fix(e.External), fix(e.Gaps)
	return e
}

func extractionItems(e extraction) int {
	return len(e.Components) + len(e.DataFlows) + len(e.TrustBoundaries) + len(e.Authentication) + len(e.Authorization) +
		len(e.Controls) + len(e.DataStores) + len(e.External) + len(e.Gaps)
}

// ---- map stage ----------------------------------------------------------------------------

type unitOutcome struct {
	status   string
	reasons  []string
	models   []string
	decision int64
	in, out  int
	ms       int64
	calls    int
	reused   int
	parts    int
	done     map[string]bool // refs fully analyzed
	partial  map[string]bool // refs whose answer was cut
	children []string        // statuses of the parts of a split unit
}

// combineStatus: all completed -> completed; some analyzed -> partial;
// nothing analyzed -> failed when something failed, else pending.
func combineStatus(st []string) string {
	c := map[string]int{}
	for _, s := range st {
		c[s]++
	}
	switch {
	case c[stCompleted] == len(st):
		return stCompleted
	case c[stCompleted]+c[stPartial] > 0:
		return stPartial
	case c[stFailed] > 0:
		return stFailed
	}
	return stPending
}

func (o *unitOutcome) merge(p unitOutcome) {
	o.reasons = append(o.reasons, p.reasons...)
	o.models = append(o.models, p.models...)
	if p.decision > 0 {
		o.decision = p.decision
	}
	o.in, o.out, o.ms, o.calls, o.reused, o.parts = o.in+p.in, o.out+p.out, o.ms+p.ms, o.calls+p.calls, o.reused+p.reused, o.parts+p.parts
	for k := range p.done {
		o.done[k] = true
	}
	for k := range p.partial {
		o.partial[k] = true
	}
	o.children = append(o.children, p.status)
	o.status = combineStatus(o.children)
}

const extractStrict = "\nYour previous answer was not the JSON object. Reply with the JSON object only; when the excerpt describes none of these, reply with the object with empty arrays."

// process analyzes one unit (reusing a stored result), splitting it when the
// answer is cut, and adds what it found to the set and document models.
func (rr *reviewRun) process(u *covPlanUnit, label string, depth int, dm *merged) unitOutcome {
	o := unitOutcome{done: map[string]bool{}, partial: map[string]bool{}, parts: 1}
	key := u.key()
	anchors := map[string]string{}
	for _, p := range u.pieces {
		anchors[p.ref] = p.anchor
	}
	apply := func(r *covResult, reused bool) {
		e := rr.remap(r)
		origin := "text"
		rr.m.addExtraction(rr.x, e, origin)
		dm.addExtraction(rr.x, e, origin)
		for _, ref := range u.refs() {
			if r.Partial {
				o.partial[ref] = true
			} else {
				o.done[ref] = true
			}
		}
		o.status = stCompleted
		if r.Partial {
			o.status = stPartial
			o.reasons = append(o.reasons, r.Reason)
		}
		if r.Model != "" {
			o.models = append(o.models, r.Model)
		}
		if reused {
			o.reused++
		} else {
			o.decision = r.DecisionID
		}
	}
	splitRun := func(reason string) (unitOutcome, bool) {
		parts := u.split()
		if parts == nil || depth >= covMaxSplitDepth {
			return o, false
		}
		rr.saveResult(&covResult{Key: key, Split: true, Reason: reason, At: time.Now().UTC()})
		agg := unitOutcome{done: map[string]bool{}, partial: map[string]bool{}, calls: o.calls, in: o.in, out: o.out, ms: o.ms, models: o.models}
		for i, p := range parts {
			agg.merge(rr.process(p, fmt.Sprintf("%s.%d", label, i+1), depth+1, dm))
		}
		return agg, true
	}
	if r, ok := rr.loadResult(key); ok && !(r.Partial && rr.cov.Options.RetryPartial) {
		if r.Split {
			if agg, ok := splitRun(r.Reason); ok {
				return agg
			}
		} else {
			apply(r, true)
			return o
		}
	}
	if rr.ctx.Err() != nil {
		o.status, o.reasons = stPending, []string{"the run was stopped before this unit"}
		return o
	}
	from, to := u.lineRange()
	where := strings.Join(u.refs(), ",")
	if from > 0 {
		where += fmt.Sprintf(" L%d-L%d", from, to)
	}
	stage := fmt.Sprintf("%s %s %s", label, clipText(u.file.Path, 90), where)
	text := u.text()
	var e extraction
	res, err := rr.runner.runJSON(stage, llmroute.JobDocExtract, rr.scopeFor(u.sensitive), extractSchema, text, nil, &e)
	if err != nil && res.Output != "" && !res.Truncated() && rr.ctx.Err() == nil {
		// One stricter retry for an answer that is prose instead of JSON.
		o.calls++
		o.in, o.out, o.ms = o.in+res.InTokens, o.out+res.OutTokens, o.ms+res.LatencyMS
		e = extraction{}
		res, err = rr.runner.runJSON(stage+" (retry)", llmroute.JobDocExtract, rr.scopeFor(u.sensitive), extractSchema+extractStrict, text, nil, &e)
	}
	if res.Reused {
		o.reused++
	} else {
		o.calls++
	}
	o.in, o.out, o.ms = o.in+res.InTokens, o.out+res.OutTokens, o.ms+res.LatencyMS
	if res.Model != "" {
		o.models = append(o.models, res.Model)
	}
	if err == nil {
		r := &covResult{Key: key, Model: res.Model, DecisionID: res.DecisionID, Anchors: anchors, Extraction: e,
			InTokens: res.InTokens, OutTokens: res.OutTokens, ElapsedMS: res.LatencyMS, At: time.Now().UTC()}
		rr.saveResult(r)
		apply(r, false)
		return o
	}
	if rr.ctx.Err() != nil {
		o.status, o.reasons = stPending, []string{"the run was stopped during this unit"}
		return o
	}
	if res.Output != "" {
		reason := "answer not usable: " + clipText(err.Error(), 160)
		if res.Truncated() {
			reason = fmt.Sprintf("answer cut by the output limit (%d output tokens)", res.OutTokens)
		}
		if agg, ok := splitRun(reason); ok {
			return agg
		}
		if fixed, ok := salvageJSON(res.Output); ok {
			var pe extraction
			if decodeModelJSON(fixed, &pe) == nil && extractionItems(pe) > 0 {
				r := &covResult{Key: key, Partial: true, Model: res.Model, DecisionID: res.DecisionID, Anchors: anchors, Extraction: pe,
					Reason:   reason + fmt.Sprintf("; %d complete item(s) kept, the rest of the answer is lost", extractionItems(pe)),
					InTokens: res.InTokens, OutTokens: res.OutTokens, ElapsedMS: res.LatencyMS, At: time.Now().UTC()}
				rr.saveResult(r)
				apply(r, false)
				return o
			}
		}
		o.status, o.reasons = stFailed, []string{reason + "; the unit cannot be split further"}
		return o
	}
	o.status, o.reasons = stFailed, []string{clipText(err.Error(), 240)}
	return o
}

// mapStage runs every planned unit and keeps the coverage record current.
func (rr *reviewRun) mapStage(plan map[*covDoc][]*covPlanUnit) {
	total := rr.cov.Units
	n := 0
	done := map[string]bool{}
	partial := map[string]bool{}
	docsDone := 0
	for _, doc := range rr.cov.Docs {
		units := plan[doc]
		if doc.Status == stSkipped || (doc.Status == stFailed && len(units) == 0) {
			continue
		}
		rr.covMu.Lock()
		doc.Status = stProcessing
		rr.covMu.Unlock()
		rr.saveLedger()
		dm := &merged{index: map[string]*mItem{}}
		models := map[string]bool{}
		var reasons []string
		for i, u := range units {
			n++
			lu := doc.Units[i]
			rr.covMu.Lock()
			lu.Status = stProcessing
			rr.covMu.Unlock()
			o := rr.process(u, fmt.Sprintf("[%s %d/%d]", rr.cov.Mode, n, total), 0, dm)
			rr.covMu.Lock()
			lu.Status, lu.Reason = o.status, clipText(strings.Join(dedupStrings(o.reasons), "; "), 400)
			lu.Model, lu.DecisionID = strings.Join(dedupStrings(o.models), ", "), o.decision
			lu.InTokens, lu.OutTokens, lu.ElapsedMS, lu.Calls, lu.Reused = o.in, o.out, o.ms, o.calls, o.calls == 0 && o.reused > 0
			if o.parts > 1 {
				lu.Parts = o.parts
			}
			doc.InTokens, doc.OutTokens, doc.ElapsedMS = doc.InTokens+o.in, doc.OutTokens+o.out, doc.ElapsedMS+o.ms
			rr.cov.Calls, rr.cov.InTokens, rr.cov.OutTokens = rr.cov.Calls+o.calls, rr.cov.InTokens+o.in, rr.cov.OutTokens+o.out
			if lu.Reused {
				rr.cov.Reused++
			}
			rr.covMu.Unlock()
			for _, m := range o.models {
				models[m] = true
			}
			if o.status != stCompleted && lu.Reason != "" {
				reasons = append(reasons, lu.ID+": "+lu.Reason)
			}
			for k := range o.done {
				done[k] = true
			}
			for k := range o.partial {
				partial[k] = true
			}
			rr.saveLedger()
		}
		rr.covMu.Lock()
		rr.finishDoc(doc, done, partial, models, reasons, dm)
		if doc.Status == stCompleted {
			docsDone++
		}
		rr.covMu.Unlock()
		rr.saveLedger()
		rr.runner.prog.emit(doc.Status == stFailed, fmt.Sprintf("%s: document %s %s - %d/%d section(s) analyzed%s; documents completed %d/%d",
			rr.runner.label, doc.Path, doc.Status, doc.SectionsDone, doc.SectionsTotal, map[bool]string{true: " (" + clipText(doc.Reason, 160) + ")", false: ""}[doc.Reason != ""], docsDone, len(rr.cov.Docs)),
			map[string]any{"stage": "coverage", "document": doc.Path, "status": doc.Status, "sections_analyzed": doc.SectionsDone, "sections_total": doc.SectionsTotal})
	}
}

// finishDoc sets a document's status from its units (covMu held).
func (rr *reviewRun) finishDoc(doc *covDoc, done, partial map[string]bool, models map[string]bool, reasons []string, dm *merged) {
	f := rr.x.FileByPath(doc.Path)
	doc.SectionsDone, doc.SectionsPartial = 0, 0
	if f != nil && f.Kind == attachproc.DocSVG {
		if done[f.DiagramID] {
			doc.SectionsDone = 1
		} else if partial[f.DiagramID] {
			doc.SectionsPartial = 1
		}
	} else if f != nil {
		for _, s := range f.Sections {
			ref := s.Ref
			if s.DupOf != "" {
				ref = s.DupOf
			}
			switch {
			case done[ref] || rr.emptyRefs[ref]:
				doc.SectionsDone++
			case partial[ref]:
				doc.SectionsPartial++
			}
		}
	}
	var statuses []string
	for _, u := range doc.Units {
		statuses = append(statuses, u.Status)
	}
	doc.Status = combineStatus(statuses)
	if doc.Limited != "" && doc.Status == stCompleted {
		doc.Status = stPartial
	}
	var why []string
	if doc.Limited != "" {
		why = append(why, doc.Limited)
	}
	if doc.Status != stCompleted {
		why = append(why, reasons...)
	}
	doc.Reason = clipText(strings.Join(why, "; "), 700)
	doc.Models = doc.Models[:0]
	for m := range models {
		doc.Models = append(doc.Models, m)
	}
	sort.Strings(doc.Models)
	doc.Found = map[string]int{"components": len(dm.Components), "data_flows": len(dm.Flows), "trust_boundaries": len(dm.Boundaries),
		"authentication": len(dm.AuthN), "authorization": len(dm.AuthZ), "security_controls": len(dm.Controls),
		"data_stores": len(dm.Stores), "external_dependencies": len(dm.External), "gaps": len(dm.Gaps)}
	rr.docModels[doc.Path] = dm
}

// ---- plan --------------------------------------------------------------------------------

// planCoverage builds the coverage record: every file in the selected paths,
// with what will be analyzed and why anything is not.
func (rr *reviewRun) planCoverage(prev *covLedger) (map[*covDoc][]*covPlanUnit, error) {
	budget := min(covUnitBytes, max(covMinUnitBytes, rr.perCall(llmroute.JobDocExtract)))
	plan := map[*covDoc][]*covPlanUnit{}
	rr.anchorRef = map[string]string{}
	inScope := map[string]bool{}
	for _, f := range rr.files {
		inScope[f.Path] = true
	}
	var docs []*covDoc
	for i := range rr.x.Files {
		f := &rr.x.Files[i]
		if !inPaths(f.Path, rr.cov.Options.Paths) {
			continue
		}
		for _, s := range f.Sections {
			rr.anchorRef[f.Path+"|"+s.SHA256] = s.Ref
		}
		if f.DiagramID != "" {
			rr.anchorRef[f.Path+"|"+f.SHA256] = f.DiagramID
		}
		doc := &covDoc{Path: f.Path, Kind: string(f.Kind), SHA256: f.SHA256, Sensitive: len(f.Sensitive) > 0, Status: stPending, SectionsTotal: len(f.Sections)}
		if f.Kind == attachproc.DocSVG {
			doc.SectionsTotal = 1
		}
		switch {
		case f.Error != "":
			doc.Status, doc.Reason = stFailed, "the file could not be read or parsed: "+f.Error
		case f.DupOf != "":
			doc.Status, doc.Reason = stSkipped, "identical to "+f.DupOf+" (analyzed once there)"
		case !inScope[f.Path]:
			doc.Status, doc.Reason = stSkipped, "not in the analyzed scope"
		default:
			plan[doc] = rr.planFile(f, doc, budget)
		}
		docs = append(docs, doc)
	}
	if rr.cov.Mode == modeQuick {
		rr.selectQuick(docs, plan)
	}
	total := 0
	for _, d := range docs {
		total += len(plan[d])
	}
	if total > covMaxUnits {
		return nil, fmt.Errorf("the selected documentation needs %d model calls, more than the %d one run may plan; narrow paths and review it in parts (nothing was skipped silently)", total, covMaxUnits)
	}
	// Units get stable ids in plan order; a resumed run shows them as before.
	n := 0
	for _, d := range docs {
		for _, u := range plan[d] {
			n++
			from, to := u.lineRange()
			d.Units = append(d.Units, &covUnit{ID: fmt.Sprintf("U%d", n), Key: u.key(), Refs: u.refs(), FromLine: from, ToLine: to, Bytes: len(u.text()), Status: stPending})
		}
	}
	rr.covMu.Lock()
	rr.cov.Docs, rr.cov.Units = docs, total
	rr.covMu.Unlock()
	if prev != nil {
		rr.note(fmt.Sprintf("continues run %s (%s, started %s): results of units already analyzed are reused without model calls", prev.RunID, prev.Mode, prev.Started.Format(time.RFC3339)))
	}
	return plan, nil
}

var relevanceRank = map[string]int{"high": 0, "medium": 1, "low": 2}

// selectQuick keeps the most relevant documents within the unit limit and
// marks the rest skipped (with the reason) or partial.
func (rr *reviewRun) selectQuick(docs []*covDoc, plan map[*covDoc][]*covPlanUnit) {
	limit := rr.cov.Options.MaxUnits
	order := make([]*covDoc, 0, len(docs))
	for _, d := range docs {
		if _, ok := plan[d]; ok {
			order = append(order, d)
		}
	}
	rank := func(d *covDoc) int {
		if c, ok := rr.class[d.Path]; ok {
			if r, ok := relevanceRank[strings.ToLower(strings.TrimSpace(string(c.Relevance)))]; ok {
				return r
			}
		}
		if d.Kind == string(attachproc.DocSVG) {
			return 1
		}
		return 3
	}
	sort.SliceStable(order, func(i, j int) bool { return rank(order[i]) < rank(order[j]) })
	used := 0
	for _, d := range order {
		units := plan[d]
		switch {
		case used >= limit:
			d.Status, d.Reason = stSkipped, fmt.Sprintf("not selected in the quick review (limit %d model calls); use coverage=full to analyze it", limit)
			delete(plan, d)
		case used+len(units) > limit:
			keep := limit - used
			d.Limited = fmt.Sprintf("quick review limit: %d of %d part(s) analyzed; use coverage=full or targeted for the rest", keep, len(units))
			plan[d] = units[:keep]
			used = limit
		default:
			used += len(units)
		}
	}
}

func (rr *reviewRun) note(s string) {
	rr.notes = append(rr.notes, s)
	rr.covMu.Lock()
	rr.cov.Notes = append(rr.cov.Notes, s)
	rr.covMu.Unlock()
}

// ---- partial JSON --------------------------------------------------------------------------

// salvageJSON closes a JSON object cut mid-way after its last complete
// element of an array, so the complete items of a cut answer can be used.
func salvageJSON(out string) (string, bool) {
	s := out
	start := strings.IndexByte(s, '{')
	if start < 0 {
		return "", false
	}
	s = s[start:]
	var stack []byte
	inStr, esc := false, false
	cut, cutStack := -1, []byte(nil)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inStr {
			switch {
			case esc:
				esc = false
			case c == '\\':
				esc = true
			case c == '"':
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '{', '[':
			stack = append(stack, c)
		case '}', ']':
			if len(stack) == 0 {
				return "", false
			}
			stack = stack[:len(stack)-1]
			if len(stack) == 0 {
				return s[:i+1], true // complete after all
			}
			if stack[len(stack)-1] == '[' {
				cut, cutStack = i+1, append([]byte{}, stack...)
			}
		}
	}
	if cut < 0 {
		return "", false
	}
	var b strings.Builder
	b.WriteString(strings.TrimRight(s[:cut], " \t\r\n,"))
	for i := len(cutStack) - 1; i >= 0; i-- {
		if cutStack[i] == '[' {
			b.WriteByte(']')
		} else {
			b.WriteByte('}')
		}
	}
	return b.String(), true
}

// ---- actions ----------------------------------------------------------------------------

func normCoverage(s string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "full", "full_coverage", "all":
		return modeFull, nil
	case "quick", "quick_review":
		return modeQuick, nil
	case "targeted", "targeted_review":
		return modeTargeted, nil
	}
	return "", fmt.Errorf("coverage must be quick, targeted or full")
}

func reviewWait(req docsetRequest) time.Duration {
	if req.WaitSeconds == nil {
		return covWaitDefault
	}
	w := time.Duration(*req.WaitSeconds) * time.Second
	return max(0, min(w, covWaitMax))
}

// reviewStatus describes the latest (or running) review of a set.
func (s *Server) reviewStatus(convID int64, name string) (actool.Result, error) {
	var l *covLedger
	running := false
	if j := runningReviewJob(convID, name); j != nil {
		l, running = j.ledger(), true
	}
	if l == nil {
		set, err := s.openDocset(convID, name, false)
		if err != nil {
			return actool.Errorf("Error: " + err.Error()), nil
		}
		defer set.Close()
		if l, err = readLedger(set); err != nil {
			return actool.Errorf("Error: no coverage record for this set yet; run action=security_review"), nil
		}
		if l.State == "running" {
			l.State = "interrupted"
		}
	}
	return actool.Text(coverageSummary(l, running, true) + "\nThe record above is computed by code; report it to the user as the actual scope of the analysis."), nil
}

func (s *Server) reviewCancel(convID int64, name string) (actool.Result, error) {
	j := runningReviewJob(convID, name)
	if j == nil {
		return actool.Errorf("Error: no review of this set is running"), nil
	}
	j.mu.Lock()
	j.userStop = true
	j.mu.Unlock()
	j.cancel()
	select {
	case <-j.done:
	case <-time.After(30 * time.Second):
	}
	return actool.Text("The review was stopped. Analyzed units are kept; action=review_resume continues from where it stopped."), nil
}

// coverageSummary renders the coverage record as text for the agent.
func coverageSummary(l *covLedger, running, perDoc bool) string {
	var b strings.Builder
	counts := map[string]int{}
	secDone, secTotal, secPartial := 0, 0, 0
	for _, d := range l.Docs {
		counts[d.Status]++
		secDone += d.SectionsDone
		secPartial += d.SectionsPartial
		secTotal += d.SectionsTotal
	}
	unitCounts := map[string]int{}
	for _, d := range l.Docs {
		for _, u := range d.Units {
			unitCounts[u.Status]++
		}
	}
	state := l.State
	if running {
		state = "running in the background"
	}
	fmt.Fprintf(&b, "Coverage of review run %s (mode %s): %s. Started %s, updated %s.\n", l.RunID, l.Mode, state, l.Started.Format(time.RFC3339), l.Updated.Format(time.RFC3339))
	fmt.Fprintf(&b, "Documents: %d in scope - %d completed, %d partial, %d failed, %d skipped, %d pending, %d processing.\n",
		len(l.Docs), counts[stCompleted], counts[stPartial], counts[stFailed], counts[stSkipped], counts[stPending], counts[stProcessing])
	fmt.Fprintf(&b, "Sections/diagrams analyzed: %d of %d (%d more with a cut answer, partial). Units: %d planned - %d completed, %d partial, %d failed, %d pending; %d reused from earlier runs; %d model calls; tokens in/out %d/%d.\n",
		secDone, secTotal, secPartial, l.Units, unitCounts[stCompleted], unitCounts[stPartial], unitCounts[stFailed], unitCounts[stPending]+unitCounts[stProcessing], l.Reused, l.Calls, l.InTokens, l.OutTokens)
	if l.Complete {
		b.WriteString("FULL COVERAGE: every document in scope was analyzed completely.\n")
	} else if !running {
		b.WriteString("INCOMPLETE COVERAGE: not every document in scope was analyzed completely; the per-document list says which and why. action=review_resume retries failed and pending parts only.\n")
	}
	for _, st := range l.Stages {
		fmt.Fprintf(&b, "Stage %s: %s", st.Name, st.Status)
		if st.Reason != "" {
			fmt.Fprintf(&b, " (%s)", clipText(st.Reason, 200))
		}
		b.WriteString("\n")
	}
	if l.Report != "" {
		fmt.Fprintf(&b, "Report: %s\n", l.Report)
	}
	if l.Error != "" {
		fmt.Fprintf(&b, "Error: %s\n", l.Error)
	}
	if perDoc {
		b.WriteString("Per document (status, sections analyzed/total, models, time, tokens in/out, reason):\n")
		for _, d := range l.Docs {
			fmt.Fprintf(&b, "- %s: %s, %d/%d", d.Path, d.Status, d.SectionsDone, d.SectionsTotal)
			if d.SectionsPartial > 0 {
				fmt.Fprintf(&b, " (+%d partial)", d.SectionsPartial)
			}
			if len(d.Models) > 0 {
				fmt.Fprintf(&b, ", %s", strings.Join(d.Models, ", "))
			}
			if d.ElapsedMS > 0 {
				fmt.Fprintf(&b, ", %.0fs", float64(d.ElapsedMS)/1000)
			}
			if d.InTokens+d.OutTokens > 0 {
				fmt.Fprintf(&b, ", %d/%d tokens", d.InTokens, d.OutTokens)
			}
			if d.Vision != "" {
				fmt.Fprintf(&b, ", vision: %s", d.Vision)
			}
			if d.Reason != "" {
				fmt.Fprintf(&b, " - %s", clipText(d.Reason, 300))
			}
			b.WriteString("\n")
		}
	}
	return b.String()
}

// ---- report helpers -----------------------------------------------------------------------

// writeDocReports writes one Markdown report per analyzed document (the
// document-level reduce) under reports/documents/.
func (rr *reviewRun) writeDocReports(reports *os.Root) {
	dir, err := subRoot(reports, covDocsDir)
	if err != nil {
		return
	}
	defer dir.Close()
	for _, d := range rr.cov.Docs {
		dm := rr.docModels[d.Path]
		if dm == nil {
			continue
		}
		var b strings.Builder
		fmt.Fprintf(&b, "# %s\n\n- %s: %s\n- %s: %d/%d", d.Path, rr.ct("status"), rr.ct("st_"+d.Status), rr.ct("sections"), d.SectionsDone, d.SectionsTotal)
		if d.SectionsPartial > 0 {
			fmt.Fprintf(&b, " (+%d %s)", d.SectionsPartial, rr.ct("st_partial"))
		}
		fmt.Fprintf(&b, "\n- %s: %s\n", rr.ct("models"), joinOr(d.Models, "–"))
		if d.Reason != "" {
			fmt.Fprintf(&b, "- %s: %s\n", rr.ct("reason"), d.Reason)
		}
		b.WriteString("\n> " + rr.t("policy", "", 0, "") + "\n")
		for _, sec := range []struct {
			title string
			items []*mItem
		}{{rr.t("h_inventory", "", 0, ""), dm.Components}, {rr.t("h_deps", "", 0, ""), dm.Flows}, {rr.t("h_boundaries", "", 0, ""), dm.Boundaries},
			{rr.t("authn", "", 0, ""), dm.AuthN}, {rr.t("authz", "", 0, ""), dm.AuthZ}, {rr.t("control", "", 0, ""), dm.Controls},
			{rr.t("store", "", 0, ""), dm.Stores}, {rr.t("external", "", 0, ""), dm.External}, {rr.t("gap", "", 0, ""), dm.Gaps}} {
			if len(sec.items) == 0 {
				continue
			}
			fmt.Fprintf(&b, "\n## %s\n\n", sec.title)
			for _, it := range sec.items {
				name := firstNonEmptyStr(it.Name, strings.TrimSpace(it.From+" → "+it.To))
				detail := firstNonEmptyStr(it.Desc, it.Data, it.Type)
				fmt.Fprintf(&b, "- **%s**", mdCell(name))
				if detail != "" {
					fmt.Fprintf(&b, " – %s", mdCell(detail))
				}
				fmt.Fprintf(&b, " (%s; %s)\n", rr.evidenceCell(it.Evidence), rr.refsCell(it.Refs))
			}
		}
		fname := strings.NewReplacer("/", "__", " ", "_").Replace(d.Path) + ".md"
		if writeRootFile(dir, fname, []byte(b.String())) == nil {
			d.Report = s3join("reports", covDocsDir, fname)
		}
	}
}

func s3join(a, b, c string) string { return a + "/" + b + "/" + c }

// coverageSection renders the real scope at the top of the report.
func (rr *reviewRun) coverageSection(b *strings.Builder) {
	l := rr.cov
	counts := map[string]int{}
	secDone, secTotal, secPartial := 0, 0, 0
	for _, d := range l.Docs {
		counts[d.Status]++
		secDone += d.SectionsDone
		secTotal += d.SectionsTotal
		secPartial += d.SectionsPartial
	}
	fmt.Fprintf(b, "\n### %s\n\n", rr.ct("h_coverage"))
	if l.Complete {
		fmt.Fprintf(b, "> **%s**\n\n", rr.ct("cov_full"))
	} else {
		fmt.Fprintf(b, "> **%s**\n\n", rr.ct("cov_incomplete"))
	}
	fmt.Fprintf(b, "- %s: **%s** (%s)\n", rr.ct("mode"), rr.ct("mode_"+l.Mode), rr.ct("mode_desc_"+l.Mode))
	fmt.Fprintf(b, "- %s: %d – %s %d, %s %d, %s %d, %s %d, %s %d\n", rr.ct("docs"), len(l.Docs),
		rr.ct("st_completed"), counts[stCompleted], rr.ct("st_partial"), counts[stPartial], rr.ct("st_failed"), counts[stFailed],
		rr.ct("st_skipped"), counts[stSkipped], rr.ct("st_pending"), counts[stPending]+counts[stProcessing])
	fmt.Fprintf(b, "- %s: %d / %d", rr.ct("sections"), secDone, secTotal)
	if secPartial > 0 {
		fmt.Fprintf(b, " (+%d %s)", secPartial, rr.ct("st_partial"))
	}
	fmt.Fprintf(b, "\n- %s: %d, %s: %d, %s: %d/%d\n", rr.ct("calls"), l.Calls, rr.ct("reused"), l.Reused, rr.ct("tokens"), l.InTokens, l.OutTokens)
	fmt.Fprintf(b, "\n| %s | %s | %s | %s | %s | %s | %s | %s |\n|---|---|---|---|---|---|---|---|\n",
		rr.ct("file"), rr.ct("status"), rr.ct("sections"), rr.ct("found"), rr.ct("models"), rr.ct("time"), rr.ct("tokens"), rr.ct("reason"))
	for _, d := range l.Docs {
		secs := fmt.Sprintf("%d/%d", d.SectionsDone, d.SectionsTotal)
		if d.SectionsPartial > 0 {
			secs += fmt.Sprintf(" (+%d)", d.SectionsPartial)
		}
		found := "–"
		if d.Found != nil {
			found = fmt.Sprintf("C %d, F %d, B %d, G %d", d.Found["components"], d.Found["data_flows"], d.Found["trust_boundaries"], d.Found["gaps"])
		}
		reason := d.Reason
		if d.Vision != "" {
			reason = strings.TrimSpace(reason + " " + rr.ct("vision_short") + ": " + d.Vision)
		}
		name := "`" + d.Path + "`"
		if d.Report != "" {
			name += " ([" + rr.ct("doc_report") + "](" + strings.TrimPrefix(d.Report, "reports/") + "))"
		}
		fmt.Fprintf(b, "| %s | %s | %s | %s | %s | %s | %s | %s |\n", name, rr.ct("st_"+d.Status), secs, found,
			mdCell(joinOr(d.Models, "–")), fmt.Sprintf("%.0f s", float64(d.ElapsedMS)/1000), fmt.Sprintf("%d/%d", d.InTokens, d.OutTokens), mdCell(clipText(firstNonEmptyStr(reason, "–"), 300)))
	}
	b.WriteString("\n")
}

func (rr *reviewRun) ct(key string) string {
	if s := coverageText[rr.lang][key]; s != "" {
		return s
	}
	return coverageText["en"][key]
}

var coverageText = map[string]map[string]string{
	"pl": {
		"h_coverage":         "0.1. Rzeczywisty zakres analizy",
		"cov_full":           "Pełne pokrycie: każdy dokument w zakresie został przeanalizowany w całości (wszystkie sekcje i diagramy).",
		"cov_incomplete":     "UWAGA: analiza NIEPEŁNA. Nie każdy dokument w zakresie został przeanalizowany w całości – tabela poniżej podaje, które i dlaczego. Wnioski dotyczą wyłącznie przeanalizowanej części.",
		"mode":               "Tryb",
		"mode_full":          "Full Coverage",
		"mode_quick":         "Quick Review",
		"mode_targeted":      "Targeted Review",
		"mode_desc_full":     "wszystkie obsługiwane dokumenty i wszystkie ich sekcje; nic nie jest pomijane z powodu rozmiaru",
		"mode_desc_quick":    "wybrane dokumenty o najwyższej istotności w limicie wywołań",
		"mode_desc_targeted": "wszystkie sekcje wskazanych dokumentów",
		"docs":               "Dokumenty w zakresie",
		"sections":           "Sekcje/diagramy przeanalizowane",
		"calls":              "Wywołania modeli w tym przebiegu",
		"reused":             "Części użyte ponownie z wcześniejszych przebiegów",
		"tokens":             "Tokeny (we/wy)",
		"file":               "Plik",
		"status":             "Status",
		"found":              "Znaleziono",
		"models":             "Modele",
		"time":               "Czas",
		"reason":             "Przyczyna / uwagi",
		"st_pending":         "oczekuje",
		"st_processing":      "w toku",
		"st_completed":       "kompletny",
		"st_partial":         "częściowy",
		"st_failed":          "błąd",
		"st_skipped":         "pominięty",
		"vision_short":       "wizja",
		"vision_off":         "nie zlecono (diagram przeanalizowany z tekstu i geometrii)",
		"vision_stopped":     "przebieg zatrzymany przed odczytem",
		"vision_limit":       "pominięto: limit %d diagramów w trybie Quick",
		"vision_norender":    "nie wyrenderowano lokalnie",
		"vision_failed":      "odczyt wizualny niedostępny",
		"vision_done":        "odczytany wizualnie",
		"doc_report":         "raport dokumentu",
	},
	"en": {
		"h_coverage":         "0.1. Actual scope of the analysis",
		"cov_full":           "Full coverage: every document in scope was analyzed completely (all sections and diagrams).",
		"cov_incomplete":     "WARNING: INCOMPLETE analysis. Not every document in scope was analyzed completely - the table below says which and why. Conclusions cover the analyzed part only.",
		"mode":               "Mode",
		"mode_full":          "Full Coverage",
		"mode_quick":         "Quick Review",
		"mode_targeted":      "Targeted Review",
		"mode_desc_full":     "every supported document and all of its sections; nothing skipped for its size",
		"mode_desc_quick":    "the most relevant documents within a call limit",
		"mode_desc_targeted": "all sections of the given documents",
		"docs":               "Documents in scope",
		"sections":           "Sections/diagrams analyzed",
		"calls":              "Model calls in this run",
		"reused":             "Parts reused from earlier runs",
		"tokens":             "Tokens (in/out)",
		"file":               "File",
		"status":             "Status",
		"found":              "Found",
		"models":             "Models",
		"time":               "Time",
		"reason":             "Reason / notes",
		"st_pending":         "pending",
		"st_processing":      "processing",
		"st_completed":       "completed",
		"st_partial":         "partial",
		"st_failed":          "failed",
		"st_skipped":         "skipped",
		"vision_short":       "vision",
		"vision_off":         "not requested (analyzed from its text and geometry)",
		"vision_stopped":     "run stopped before reading it",
		"vision_limit":       "skipped: limit of %d diagrams in a quick review",
		"vision_norender":    "not rendered locally",
		"vision_failed":      "visual reading unavailable",
		"vision_done":        "read visually",
		"doc_report":         "document report",
	},
}

// ---- helpers used by the review ----------------------------------------------------------

func newRunID(t time.Time) string { return t.Format("20060102-150405") }

// coverageComplete: every document in scope that is not a duplicate is completed.
func coverageComplete(l *covLedger) bool {
	n := 0
	for _, d := range l.Docs {
		if d.Status == stSkipped && strings.HasPrefix(d.Reason, "identical to") {
			continue
		}
		if d.Status == stSkipped && d.Reason == "not in the analyzed scope" {
			continue
		}
		if d.Status != stCompleted {
			return false
		}
		n++
	}
	return n > 0
}

var _ = agent.FrameUploadedData
