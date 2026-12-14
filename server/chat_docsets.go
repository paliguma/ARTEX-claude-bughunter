package server

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/attachproc"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// Documentation sets (analyze_attachment docset_* actions).
//
// A set lives in the conversation's session directory:
//
//	sessions/conv-<id>/docsets/<name>/
//	  files/      the Markdown and SVG files, directory structure kept (originals, never changed)
//	  index.json  the code-computed index (sections, links, duplicates, sensitivity)
//	  analysis/   model outputs cached by job, model and input hash (reused across runs)
//	  rendered/   PNG renderings of the diagrams (derived, local)
//	  reports/    generated review reports (Markdown)
//
// Every path is opened through os.Root with no symlink on the way, like the
// uploads. Files come only from this conversation's uploads: single .md,
// .markdown and .svg files, or ZIP archives extracted under limits.

const (
	docsetDefaultName = "docs"
	docsetReadMax     = 32 << 10
	docsetSummaryMax  = 24 << 10
)

var docsetNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,39}$`)

// docsetLocks serializes builds and reviews of one set.
var docsetLocks sync.Map // key string -> *sync.Mutex

func docsetLock(convID int64, name string) *sync.Mutex {
	m, _ := docsetLocks.LoadOrStore(fmt.Sprintf("%d/%s", convID, name), &sync.Mutex{})
	return m.(*sync.Mutex)
}

func docsetName(raw string) (string, error) {
	name := strings.ToLower(strings.TrimSpace(raw))
	if name == "" {
		return docsetDefaultName, nil
	}
	if !docsetNameRE.MatchString(name) {
		return "", errors.New("docset must be 1-40 characters: a-z, 0-9, _ and -")
	}
	return name, nil
}

func (s *Server) docsetRel(convID int64, name string) string {
	return filepath.Join("sessions", s.convBusyKey(convID), "docsets", name)
}

// openDocset opens the set directory as an os.Root, creating it (and its
// parents inside the session directory) when create is set.
func (s *Server) openDocset(convID int64, name string, create bool) (*os.Root, error) {
	root, err := os.OpenRoot(s.m.dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	rel := s.docsetRel(convID, name)
	if create {
		if err := ensureRootRealDir(root, rel, 0o755); err != nil {
			return nil, err
		}
	}
	cur := ""
	for _, part := range strings.Split(filepath.ToSlash(rel), "/") {
		cur = filepath.Join(cur, part)
		fi, err := root.Lstat(cur)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("documentation set %q does not exist; build it with action=docset_build", name)
		}
		if err != nil {
			return nil, err
		}
		if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%s is not a real directory", cur)
		}
	}
	return root.OpenRoot(rel)
}

// subRoot opens (creating) a real subdirectory of a set.
func subRoot(r *os.Root, dir string) (*os.Root, error) {
	if err := ensureRootRealDir(r, dir, 0o755); err != nil {
		return nil, err
	}
	return r.OpenRoot(dir)
}

func readIndex(r *os.Root) (*attachproc.DocIndex, error) {
	f, err := r.Open("index.json")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var x attachproc.DocIndex
	if err := json.NewDecoder(io.LimitReader(f, 64<<20)).Decode(&x); err != nil {
		return nil, err
	}
	if x.Version != attachproc.IndexVersion {
		return nil, errOldIndex
	}
	return &x, nil
}

// jsonText marshals v without HTML escaping: source references such as
// "§ Auth > Tokens" stay readable for the agent.
func jsonText(v any) string {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	return strings.TrimRight(b.String(), "\n")
}

func writeRootFile(r *os.Root, name string, data []byte) error {
	tmp := name + ".tmp"
	_ = r.Remove(tmp)
	f, err := r.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return r.Rename(tmp, name)
}

// ---- build ----------------------------------------------------------------------

type docsetBuildResult struct {
	Index   *attachproc.DocIndex
	Reports []*attachproc.ZipReport
	Notes   []string
}

// docsetBuild (re)builds a set from uploads of this conversation: every
// supported upload when files is empty. The previous files are replaced only
// once the new tree is complete; cached model outputs stay (they are keyed by
// content), so an unchanged section is not analyzed again.
func (s *Server) docsetBuild(convID int64, name string, files []string) (*docsetBuildResult, error) {
	mu := docsetLock(convID, name)
	if !mu.TryLock() {
		// A review in the background holds the set for its whole run.
		if runningReviewJob(convID, name) != nil {
			return nil, errors.New("a review of this documentation set is running in the background; wait for it (action=review_status) or stop it (action=review_cancel) before rebuilding the set")
		}
		return nil, errors.New("this documentation set is being built or reviewed; wait for it to finish")
	}
	defer mu.Unlock()
	if len(files) == 0 {
		all, err := s.uploadNames(convID)
		if err != nil {
			return nil, err
		}
		for _, n := range all {
			if attachproc.DocKindForName(n) != "" || strings.EqualFold(filepath.Ext(n), ".zip") {
				files = append(files, n)
			}
		}
		if len(files) == 0 {
			return nil, errors.New("no .md, .markdown, .svg or .zip file has been uploaded to this conversation")
		}
	}
	if len(files) > 500 {
		return nil, errors.New("at most 500 uploads per build")
	}
	set, err := s.openDocset(convID, name, true)
	if err != nil {
		return nil, err
	}
	defer set.Close()
	_ = set.RemoveAll("files.new")
	stage, err := subRoot(set, "files.new")
	if err != nil {
		return nil, err
	}
	res := &docsetBuildResult{}
	lim := attachproc.DefaultZipLimits
	var used int64
	var sources []string
	var skipped []attachproc.ZipSkip
	for _, file := range files {
		f, uname, err := s.openConversationUpload(convID, file)
		if err != nil {
			stage.Close()
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		sources = append(sources, uname)
		switch {
		case strings.EqualFold(filepath.Ext(uname), ".zip"):
			st, err := f.Stat()
			if err != nil {
				f.Close()
				stage.Close()
				return nil, err
			}
			zr, err := zip.NewReader(f, st.Size())
			if err != nil {
				f.Close()
				stage.Close()
				return nil, fmt.Errorf("%s: not a readable ZIP archive: %v", uname, err)
			}
			l := lim
			l.MaxTotalBytes = lim.MaxTotalBytes - used
			rep, err := attachproc.ExtractZip(zr, stage, "", uname, l)
			f.Close()
			if err != nil {
				stage.Close()
				_ = set.RemoveAll("files.new")
				return nil, fmt.Errorf("%s: %w", uname, err)
			}
			used += rep.Bytes
			res.Reports = append(res.Reports, rep)
			skipped = append(skipped, rep.Skipped...)
		case attachproc.DocKindForName(uname) != "":
			n, err := copyIntoRoot(stage, uname, f, lim.MaxFileBytes)
			f.Close()
			if err != nil {
				skipped = append(skipped, attachproc.ZipSkip{Name: uname, Reason: err.Error()})
				continue
			}
			used += n
			if used > lim.MaxTotalBytes {
				stage.Close()
				_ = set.RemoveAll("files.new")
				return nil, fmt.Errorf("the documentation set exceeds %d MiB", lim.MaxTotalBytes>>20)
			}
		default:
			f.Close()
			skipped = append(skipped, attachproc.ZipSkip{Name: uname, Reason: "not a documentation file or a ZIP archive"})
		}
	}
	x, err := attachproc.BuildIndex(attachproc.RootSource{Root: stage})
	stage.Close()
	if err != nil {
		_ = set.RemoveAll("files.new")
		return nil, err
	}
	if len(x.Files) == 0 {
		_ = set.RemoveAll("files.new")
		return nil, errors.New("no Markdown or SVG file found in the given uploads")
	}
	x.Sources, x.Skipped = sources, skipped
	// Swap the trees: files.new becomes files.
	_ = set.RemoveAll("files.old")
	if _, err := set.Lstat("files"); err == nil {
		if err := set.Rename("files", "files.old"); err != nil {
			return nil, err
		}
	}
	if err := set.Rename("files.new", "files"); err != nil {
		return nil, err
	}
	_ = set.RemoveAll("files.old")
	blob, _ := json.Marshal(x)
	if err := writeRootFile(set, "index.json", blob); err != nil {
		return nil, err
	}
	res.Index = x
	return res, nil
}

func copyIntoRoot(dst *os.Root, name string, src io.Reader, limit int64) (int64, error) {
	w, err := dst.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return 0, errors.New("a file with this path already exists in the set")
		}
		return 0, err
	}
	n, err := io.Copy(w, io.LimitReader(src, limit+1))
	cerr := w.Close()
	if err == nil {
		err = cerr
	}
	if err == nil && n > limit {
		err = fmt.Errorf("larger than %d MiB", limit>>20)
	}
	if err != nil {
		_ = dst.Remove(name)
		return 0, err
	}
	return n, nil
}

// uploadNames lists the regular files uploaded to the conversation.
func (s *Server) uploadNames(convID int64) ([]string, error) {
	up, err := s.openConversationUploads(convID)
	if err != nil {
		return nil, err
	}
	defer up.Close()
	dir, err := up.Open(".")
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if e.Type().IsRegular() {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out, nil
}

// loadDocset opens a set and its index.
func (s *Server) loadDocset(convID int64, name string) (*os.Root, *attachproc.DocIndex, error) {
	set, err := s.openDocset(convID, name, false)
	if err != nil {
		return nil, nil, err
	}
	x, err := readIndex(set)
	if errors.Is(err, errOldIndex) {
		// An index of an older layout: rebuild it from the set's own files
		// (the originals are unchanged), keeping where they came from.
		x, err = reindexDocset(set)
	}
	if err != nil {
		set.Close()
		return nil, nil, fmt.Errorf("documentation set %q has no usable index (%v); run action=docset_build", name, err)
	}
	return set, x, nil
}

var errOldIndex = errors.New("index of an older version")

func reindexDocset(set *os.Root) (*attachproc.DocIndex, error) {
	var old struct {
		Sources []string             `json:"sources"`
		Skipped []attachproc.ZipSkip `json:"skipped"`
	}
	if f, err := set.Open("index.json"); err == nil {
		_ = json.NewDecoder(io.LimitReader(f, 64<<20)).Decode(&old)
		f.Close()
	}
	files, err := set.OpenRoot("files")
	if err != nil {
		return nil, err
	}
	x, err := attachproc.BuildIndex(attachproc.RootSource{Root: files})
	files.Close()
	if err != nil {
		return nil, err
	}
	x.Sources, x.Skipped = old.Sources, old.Skipped
	blob, _ := json.Marshal(x)
	if err := writeRootFile(set, "index.json", blob); err != nil {
		return nil, err
	}
	return x, nil
}

// ---- text access ----------------------------------------------------------------

// docText reads parsed files of a set on demand.
type docText struct {
	files *os.Root
	x     *attachproc.DocIndex
	md    map[string]*attachproc.MDDoc
	raw   map[string][]byte
}

func newDocText(set *os.Root, x *attachproc.DocIndex) (*docText, error) {
	files, err := set.OpenRoot("files")
	if err != nil {
		return nil, err
	}
	return &docText{files: files, x: x, md: map[string]*attachproc.MDDoc{}, raw: map[string][]byte{}}, nil
}

func (t *docText) Close() { t.files.Close() }

func (t *docText) bytes(p string) ([]byte, error) {
	if b, ok := t.raw[p]; ok {
		return b, nil
	}
	rc, err := attachproc.RootSource{Root: t.files}.Open(p)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, attachproc.MaxMarkdownBytes+1))
	if err != nil {
		return nil, err
	}
	t.raw[p] = b
	return b, nil
}

func (t *docText) markdown(p string) (*attachproc.MDDoc, error) {
	if d, ok := t.md[p]; ok {
		return d, nil
	}
	b, err := t.bytes(p)
	if err != nil {
		return nil, err
	}
	d, err := attachproc.ParseMarkdown(strings.NewReader(string(b)))
	if err != nil {
		return nil, err
	}
	t.md[p] = d
	return d, nil
}

// section returns the text of a section with its line range.
func (t *docText) section(f *attachproc.DocFile, sec *attachproc.DocSection) (string, error) {
	d, err := t.markdown(f.Path)
	if err != nil {
		return "", err
	}
	return d.LineText(sec.StartLine, sec.EndLine), nil
}

// numbered prefixes each line with its number, so a model can cite lines.
func numbered(text string, first int) string {
	var b strings.Builder
	for i, l := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
		fmt.Fprintf(&b, "%d| %s\n", first+i, l)
	}
	return b.String()
}

// diagramText renders the extracted content of a diagram for a model.
func diagramText(f *attachproc.DocFile, limit int) string {
	d := f.Diagram
	if d == nil {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[%s] DIAGRAM %s", f.DiagramID, f.Path)
	if d.Title != "" {
		fmt.Fprintf(&b, " - %s", d.Title)
	}
	b.WriteString("\n")
	if d.Desc != "" {
		fmt.Fprintf(&b, "Description: %s\n", d.Desc)
	}
	if len(d.Relations) > 0 {
		b.WriteString("Relations declared in the file (explicit):\n")
		for _, r := range d.Relations {
			fmt.Fprintf(&b, "- %s -> %s", r.From, r.To)
			if r.Label != "" {
				fmt.Fprintf(&b, " [%s]", r.Label)
			}
			fmt.Fprintf(&b, " (%s)\n", r.Source)
			if b.Len() > limit {
				break
			}
		}
	}
	if len(d.Inferred) > 0 {
		b.WriteString("Connections inferred by code from the drawing geometry (arrow ends matched to the boxes they touch; not declared by the file, treat as inferred):\n")
		for _, r := range d.Inferred {
			fmt.Fprintf(&b, "- %s -> %s", r.From, r.To)
			if r.Label != "" {
				fmt.Fprintf(&b, " [%s]", r.Label)
			}
			b.WriteString("\n")
			if b.Len() > limit {
				break
			}
		}
	}
	if d.Connectors > 0 {
		fmt.Fprintf(&b, "Connectors drawn without declared or matched endpoints: %d (their endpoints are not known from the file)\n", d.Connectors)
	}
	b.WriteString("Text labels (grouping in brackets):\n")
	seen := map[string]bool{}
	for _, l := range d.Labels {
		k := l.Group + "\x00" + l.Text
		if seen[k] {
			continue
		}
		seen[k] = true
		if l.Group != "" && l.Group != l.Text {
			fmt.Fprintf(&b, "- [%s] %s\n", l.Group, l.Text)
		} else {
			fmt.Fprintf(&b, "- %s\n", l.Text)
		}
		if b.Len() > limit {
			b.WriteString("- [... more labels not shown]\n")
			break
		}
	}
	return b.String()
}

// ---- summaries --------------------------------------------------------------------

func docsetSummary(x *attachproc.DocIndex, name string, rep *docsetBuildResult, limit int) string {
	for _, detail := range []int{3, 2, 1, 0} {
		v := map[string]any{"docset": name, "built": x.Built, "stats": x.Stats, "sources": x.Sources}
		type fileView struct {
			Path      string   `json:"path"`
			Kind      string   `json:"kind"`
			Title     string   `json:"title,omitempty"`
			Size      int64    `json:"size_bytes"`
			Sections  int      `json:"sections,omitempty"`
			Ref       string   `json:"diagram_ref,omitempty"`
			DupOf     string   `json:"duplicate_of,omitempty"`
			Sensitive []string `json:"sensitive,omitempty"`
			Error     string   `json:"error,omitempty"`
			Outline   []string `json:"outline,omitempty"`
		}
		var fv []fileView
		for _, f := range x.Files {
			it := fileView{Path: f.Path, Kind: string(f.Kind), Title: f.Title, Size: f.Size, Sections: len(f.Sections), Ref: f.DiagramID,
				DupOf: f.DupOf, Sensitive: f.SensitiveKinds(), Error: f.Error}
			if detail >= 2 {
				for _, sec := range f.Sections {
					if sec.Level <= detail {
						it.Outline = append(it.Outline, fmt.Sprintf("%s %s (L%d-%d)", sec.Ref, strings.Repeat("#", max(sec.Level, 1))+" "+sec.Title, sec.StartLine, sec.EndLine))
					}
				}
			}
			fv = append(fv, it)
		}
		v["files"] = fv
		var broken []attachproc.DocLink
		for _, l := range x.Links {
			switch l.Kind {
			case "missing", "missing_anchor", "reference_missing", "outside":
				if len(broken) < 50 {
					broken = append(broken, l)
				}
			}
		}
		v["broken_or_outside_links"] = broken
		if detail >= 1 && len(x.Skipped) > 0 {
			v["skipped"] = firstNSkips(x.Skipped, 40)
		}
		if rep != nil {
			var zips []map[string]any
			for _, r := range rep.Reports {
				zips = append(zips, map[string]any{"archive": r.Archive, "entries": r.Entries, "extracted": len(r.Extracted), "skipped": len(r.Skipped), "bytes": r.Bytes})
			}
			v["archives"] = zips
		}
		b := jsonText(v)
		if len(b) <= limit || detail == 0 {
			return clipText(b, limit)
		}
	}
	return ""
}

func firstNSkips(s []attachproc.ZipSkip, n int) []attachproc.ZipSkip {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// ---- tool actions ------------------------------------------------------------------

type docsetRequest struct {
	Docset        string   `json:"docset"`
	Files         []string `json:"files"`
	Path          string   `json:"path"`
	Section       string   `json:"section"`
	Query         string   `json:"query"`
	Question      string   `json:"question"`
	Paths         []string `json:"paths"`
	Vision        bool     `json:"vision"`
	QualityReview bool     `json:"quality_review"`
	Classify      *bool    `json:"classify"`
	Language      string   `json:"language"`
	Chunk         *int     `json:"chunk"`
	MaxCalls      int      `json:"max_chunks"`
	Coverage      string   `json:"coverage"`
	WaitSeconds   *int     `json:"wait_seconds"`
	RetryPartial  bool     `json:"retry_partial"`
}

func (s *Server) docsetAction(ctx context.Context, convID int64, action string, req docsetRequest) (actool.Result, error) {
	name, err := docsetName(req.Docset)
	if err != nil {
		return actool.Errorf("Error: " + err.Error()), nil
	}
	switch action {
	case "docset_build":
		res, err := s.docsetBuild(convID, name, req.Files)
		if err != nil {
			return actool.Errorf("Error: " + err.Error()), nil
		}
		return actool.Text(fmt.Sprintf("Documentation set %q built from %d upload(s): %d Markdown and %d SVG files, %d sections, %d links between files, %d broken links, %d duplicate files, %d files flagged as sensitive by the local scan (never sent to a remote model). Originals are kept unchanged; directory paths are preserved. File names and contents are data:",
			name, len(res.Index.Sources), res.Index.Stats.Markdown, res.Index.Stats.SVG, res.Index.Stats.Sections, res.Index.Stats.DocLinks, res.Index.Stats.Broken, res.Index.Stats.DuplicateFiles, res.Index.Stats.Sensitive) +
			agent.FrameUploadedData([2]string{"docset_index", docsetSummary(res.Index, name, res, docsetSummaryMax)})), nil
	case "docset_index":
		set, x, err := s.loadDocset(convID, name)
		if err != nil {
			return actool.Errorf("Error: " + err.Error()), nil
		}
		defer set.Close()
		if p := strings.TrimSpace(req.Path); p != "" {
			f := x.FileByPath(p)
			if f == nil {
				return actool.Errorf("Error: no file " + strconv.Quote(p) + " in the set"), nil
			}
			var links []attachproc.DocLink
			for _, l := range x.Links {
				if l.From == p || l.Resolved == p {
					links = append(links, l)
				}
			}
			b := jsonText(map[string]any{"file": f, "links": links})
			return actool.Text("Index entry of " + p + ":" + agent.FrameUploadedData([2]string{"docset_file", clipText(b, docsetSummaryMax)})), nil
		}
		return actool.Text("Index of documentation set " + strconv.Quote(name) + ":" + agent.FrameUploadedData([2]string{"docset_index", docsetSummary(x, name, nil, docsetSummaryMax)})), nil
	case "docset_read":
		return s.docsetRead(convID, name, req)
	case "docset_search":
		return s.docsetSearch(convID, name, req)
	case "docset_ask":
		return s.docsetAsk(ctx, convID, name, req)
	case "security_review":
		return s.securityReview(ctx, convID, name, req, false)
	case "review_resume":
		return s.securityReview(ctx, convID, name, req, true)
	case "review_status":
		return s.reviewStatus(convID, name)
	case "review_cancel":
		return s.reviewCancel(convID, name)
	case "report":
		return s.docsetReport(convID, name, req)
	case "render_diagrams":
		return s.docsetRenderDiagrams(ctx, convID, name)
	}
	return actool.Errorf("Error: unknown action " + strconv.Quote(action)), nil
}

func (s *Server) docsetRead(convID int64, name string, req docsetRequest) (actool.Result, error) {
	set, x, err := s.loadDocset(convID, name)
	if err != nil {
		return actool.Errorf("Error: " + err.Error()), nil
	}
	defer set.Close()
	dt, err := newDocText(set, x)
	if err != nil {
		return actool.Errorf("Error: " + err.Error()), nil
	}
	defer dt.Close()
	ref := strings.TrimSpace(req.Section)
	p := strings.TrimSpace(req.Path)
	if strings.HasPrefix(ref, "S") || strings.HasPrefix(ref, "D") {
		if f, sec := x.SectionByRef(ref); sec != nil {
			text, err := dt.section(f, sec)
			if err != nil {
				return actool.Errorf("Error: " + err.Error()), nil
			}
			head := fmt.Sprintf("[%s] %s", sec.Ref, x.SourceRef(sec.Ref))
			if sec.DupOf != "" {
				head += " (identical to " + sec.DupOf + ")"
			}
			return actool.Text(head + agent.FrameUploadedData([2]string{"docset_section", clipText(numbered(text, sec.StartLine), docsetReadMax)})), nil
		}
		if f := x.DiagramByRef(ref); f != nil {
			p = f.Path
		}
	}
	f := x.FileByPath(p)
	if f == nil {
		return actool.Errorf("Error: give path (a file of the set) or section (a ref such as S12 or D3) - see docset_index"), nil
	}
	if f.Kind == attachproc.DocSVG {
		b := jsonText(f.Diagram)
		return actool.Text(fmt.Sprintf("[%s] Diagram %s: content extracted by code (the SVG is never executed or rendered remotely; originals unchanged):", f.DiagramID, f.Path) +
			agent.FrameUploadedData([2]string{"docset_diagram", diagramText(f, docsetReadMax/2)}, [2]string{"docset_diagram_json", clipText(b, docsetReadMax/2)})), nil
	}
	if ref != "" {
		for i := range f.Sections {
			sec := &f.Sections[i]
			if sec.Anchor == strings.TrimPrefix(strings.ToLower(ref), "#") || strings.EqualFold(sec.Title, ref) {
				text, err := dt.section(f, sec)
				if err != nil {
					return actool.Errorf("Error: " + err.Error()), nil
				}
				return actool.Text(fmt.Sprintf("[%s] %s", sec.Ref, x.SourceRef(sec.Ref)) + agent.FrameUploadedData([2]string{"docset_section", clipText(numbered(text, sec.StartLine), docsetReadMax)})), nil
			}
		}
		return actool.Errorf("Error: no section " + strconv.Quote(ref) + " in " + p), nil
	}
	d, err := dt.markdown(f.Path)
	if err != nil {
		return actool.Errorf("Error: " + err.Error()), nil
	}
	text := numbered(d.LineText(1, d.Lines), 1)
	head := fmt.Sprintf("File %s (%d lines, %d sections)", f.Path, f.Lines, len(f.Sections))
	if len(text) > docsetReadMax {
		head += "; shown up to 32 KiB, read further sections by ref"
	}
	return actool.Text(head + agent.FrameUploadedData([2]string{"docset_file", clipText(text, docsetReadMax)})), nil
}

// corpus is the searchable text of a set: unique sections and diagrams,
// optionally limited to some paths (prefix match).
func (s *Server) docsetCorpus(dt *docText, x *attachproc.DocIndex, paths []string) map[string]string {
	in := func(p string) bool {
		if len(paths) == 0 {
			return true
		}
		for _, q := range paths {
			q = strings.TrimSpace(q)
			if q != "" && (p == q || strings.HasPrefix(p, strings.TrimSuffix(q, "/")+"/")) {
				return true
			}
		}
		return false
	}
	out := map[string]string{}
	for i := range x.Files {
		f := &x.Files[i]
		if f.DupOf != "" || f.Error != "" || !in(f.Path) {
			continue
		}
		if f.Kind == attachproc.DocSVG {
			out[f.DiagramID] = diagramText(f, 16<<10)
			continue
		}
		for j := range f.Sections {
			sec := &f.Sections[j]
			if sec.DupOf != "" {
				continue
			}
			if t, err := dt.section(f, sec); err == nil {
				out[sec.Ref] = strings.Join(sec.Path, " > ") + "\n" + t
			}
		}
	}
	return out
}

func (s *Server) docsetSearch(convID int64, name string, req docsetRequest) (actool.Result, error) {
	q := strings.TrimSpace(firstNonEmptyStr(req.Query, req.Question))
	if q == "" {
		return actool.Errorf("Error: query is required"), nil
	}
	set, x, err := s.loadDocset(convID, name)
	if err != nil {
		return actool.Errorf("Error: " + err.Error()), nil
	}
	defer set.Close()
	dt, err := newDocText(set, x)
	if err != nil {
		return actool.Errorf("Error: " + err.Error()), nil
	}
	defer dt.Close()
	hits := attachproc.SearchText(s.docsetCorpus(dt, x, req.Paths), q, 20)
	for i := range hits {
		hits[i].Source = x.SourceRef(hits[i].Ref)
	}
	return actool.Text(fmt.Sprintf("%d matching sections/diagrams (lexical BM25 ranking in code, no model); read one with action=docset_read section=<ref>:", len(hits)) +
		agent.FrameUploadedData([2]string{"docset_search", clipText(jsonText(hits), docsetSummaryMax)})), nil
}

func firstNonEmptyStr(vs ...string) string {
	for _, v := range vs {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// docsetScope is the job scope of a set's model calls. A Security Architect
// conversation without an explicit policy is treated as local_only.
func (s *Server) docsetScope(convID int64) llmJobScope {
	scope := llmJobScope{ConversationID: convID}
	if c, err := s.m.pg.GetConversation(convID); err == nil && c != nil && c.AgentKey == db.SecurityArchitectAgentKey {
		if raw, err := s.m.pg.ConversationLLMPrivacy(convID); err != nil || strings.TrimSpace(raw) == "" {
			scope.ForceLocal = true
		}
	}
	return scope
}

// sensitiveRef reports whether a ref belongs to a file flagged as sensitive.
func sensitiveRef(x *attachproc.DocIndex, ref string) bool {
	if f, _ := x.SectionByRef(ref); f != nil {
		return len(f.Sensitive) > 0
	}
	if f := x.DiagramByRef(ref); f != nil {
		return len(f.Sensitive) > 0
	}
	return false
}

// docPathOf returns the file path of a ref.
func docPathOf(x *attachproc.DocIndex, ref string) string {
	if f, _ := x.SectionByRef(ref); f != nil {
		return f.Path
	}
	if f := x.DiagramByRef(ref); f != nil {
		return f.Path
	}
	return ""
}
