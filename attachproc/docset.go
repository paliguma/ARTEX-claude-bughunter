package attachproc

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Documentation sets: many Markdown and SVG files, from several uploads or a
// ZIP archive, indexed together. The index is computed by code only and keeps
// every file's directory path, sections with line ranges, links resolved
// between the files, content duplicates and a local sensitivity scan. Nothing
// is fetched, executed or followed outside the set.

// DocKind is the kind of a documentation file.
type DocKind string

const (
	DocMarkdown DocKind = "markdown"
	DocSVG      DocKind = "svg"
)

// DocKindForName maps a file name to a documentation kind ("" = not one).
func DocKindForName(name string) DocKind {
	switch strings.ToLower(path.Ext(name)) {
	case ".md", ".markdown":
		return DocMarkdown
	case ".svg":
		return DocSVG
	}
	return ""
}

// ---- ZIP extraction -------------------------------------------------------------

// ZipLimits bound what one archive may expand to.
type ZipLimits struct {
	MaxEntries    int   // entries in the central directory, files and directories
	MaxFiles      int   // files extracted
	MaxFileBytes  int64 // one extracted file
	MaxTotalBytes int64 // all extracted files together
	MaxRatio      int64 // uncompressed / compressed size of one entry
	MaxDepth      int   // directory levels
	MaxPathBytes  int
}

// DefaultZipLimits are the limits used for uploaded documentation archives.
var DefaultZipLimits = ZipLimits{
	MaxEntries:    10000,
	MaxFiles:      2000,
	MaxFileBytes:  16 << 20,
	MaxTotalBytes: 256 << 20,
	MaxRatio:      200,
	MaxDepth:      16,
	MaxPathBytes:  512,
}

// ZipSkip is an entry that was not extracted, with the reason.
type ZipSkip struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

// ZipReport describes one extraction.
type ZipReport struct {
	Archive   string    `json:"archive"`
	Entries   int       `json:"entries"`
	Extracted []string  `json:"extracted"`
	Skipped   []ZipSkip `json:"skipped,omitempty"`
	Bytes     int64     `json:"bytes"`
}

// ErrZipRefused stops an extraction as a whole (limits, a zip bomb).
var ErrZipRefused = errors.New("archive refused")

// CleanArchivePath validates an archive member name and returns its clean
// slash-separated relative path. Absolute paths, drive letters, backslashes,
// "..", control characters and over-deep or over-long paths are refused.
func CleanArchivePath(name string, lim ZipLimits) (string, error) {
	switch {
	case name == "":
		return "", errors.New("empty name")
	case !utf8.ValidString(name):
		return "", errors.New("name is not valid UTF-8")
	case strings.ContainsAny(name, "\\\x00"):
		return "", errors.New("backslash or NUL in name")
	case strings.HasPrefix(name, "/"):
		return "", errors.New("absolute path")
	case len(name) >= 2 && name[1] == ':':
		return "", errors.New("drive letter")
	case len(name) > lim.MaxPathBytes:
		return "", errors.New("path too long")
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return "", errors.New("control character in name")
		}
	}
	parts := strings.Split(strings.TrimSuffix(name, "/"), "/")
	var clean []string
	for _, p := range parts {
		switch p {
		case "", ".":
			continue
		case "..":
			return "", errors.New("parent directory reference (path traversal)")
		}
		clean = append(clean, p)
	}
	if len(clean) == 0 {
		return "", errors.New("empty path")
	}
	if len(clean) > lim.MaxDepth+1 {
		return "", errors.New("directory nesting too deep")
	}
	return strings.Join(clean, "/"), nil
}

// ExtractZip extracts the Markdown and SVG files of an archive into dst under
// prefix, keeping their directory structure. Other files, links, nested
// archives and refused names are skipped and listed. Sizes are enforced on the
// bytes actually read, not on the sizes the archive declares. An archive
// whose limits are exceeded, or with an entry over the compression ratio
// limit, is refused as a whole; what was written stays in dst for the caller
// to remove.
func ExtractZip(zr *zip.Reader, dst *os.Root, prefix, archive string, lim ZipLimits) (*ZipReport, error) {
	rep := &ZipReport{Archive: archive, Entries: len(zr.File)}
	if len(zr.File) > lim.MaxEntries {
		return rep, fmt.Errorf("%w: %d entries (limit %d)", ErrZipRefused, len(zr.File), lim.MaxEntries)
	}
	seen := map[string]bool{}
	folded := map[string]string{}
	skip := func(name, reason string) {
		if len(rep.Skipped) < 500 {
			rep.Skipped = append(rep.Skipped, ZipSkip{Name: clip(name, 200), Reason: reason})
		}
	}
	for _, f := range zr.File {
		mode := f.Mode()
		if f.FileInfo().IsDir() || strings.HasSuffix(f.Name, "/") {
			continue
		}
		rel, err := CleanArchivePath(f.Name, lim)
		if err != nil {
			skip(f.Name, err.Error())
			continue
		}
		switch {
		case mode&fs.ModeSymlink != 0:
			skip(f.Name, "symbolic link")
			continue
		case !mode.IsRegular():
			skip(f.Name, "not a regular file")
			continue
		case f.Flags&0x1 != 0:
			skip(f.Name, "encrypted entry")
			continue
		case f.Method != zip.Store && f.Method != zip.Deflate:
			skip(f.Name, "unsupported compression method")
			continue
		}
		base := path.Base(rel)
		if strings.HasPrefix(base, ".") || strings.HasPrefix(rel, "__MACOSX/") {
			skip(f.Name, "hidden or metadata file")
			continue
		}
		if DocKindForName(rel) == "" {
			reason := "not a documentation file (.md, .markdown, .svg)"
			if strings.EqualFold(path.Ext(rel), ".zip") {
				reason = "nested archive (not extracted)"
			}
			skip(f.Name, reason)
			continue
		}
		if f.UncompressedSize64 > uint64(lim.MaxFileBytes) {
			skip(f.Name, fmt.Sprintf("larger than %d MiB", lim.MaxFileBytes>>20))
			continue
		}
		if f.CompressedSize64 > 0 && f.UncompressedSize64/f.CompressedSize64 > uint64(lim.MaxRatio) ||
			f.CompressedSize64 == 0 && f.UncompressedSize64 > 0 {
			return rep, fmt.Errorf("%w: entry %q expands %d bytes from %d (ratio limit %d): possible zip bomb", ErrZipRefused, clip(f.Name, 120), f.UncompressedSize64, f.CompressedSize64, lim.MaxRatio)
		}
		if seen[rel] {
			skip(f.Name, "duplicate entry name")
			continue
		}
		if other, ok := folded[strings.ToLower(rel)]; ok {
			skip(f.Name, "differs only in letter case from "+clip(other, 120))
			continue
		}
		if len(rep.Extracted) >= lim.MaxFiles {
			return rep, fmt.Errorf("%w: more than %d documentation files", ErrZipRefused, lim.MaxFiles)
		}
		target := rel
		if prefix != "" {
			target = prefix + "/" + rel
		}
		n, err := extractEntry(f, dst, target, lim, rep.Bytes)
		if err != nil {
			if errors.Is(err, ErrZipRefused) {
				return rep, err
			}
			skip(f.Name, err.Error())
			continue
		}
		seen[rel] = true
		folded[strings.ToLower(rel)] = rel
		rep.Bytes += n
		rep.Extracted = append(rep.Extracted, target)
	}
	return rep, nil
}

func extractEntry(f *zip.File, dst *os.Root, target string, lim ZipLimits, total int64) (int64, error) {
	if dir := path.Dir(target); dir != "." {
		if err := dst.MkdirAll(dir, 0o755); err != nil {
			return 0, fmt.Errorf("create directory: %v", err)
		}
	}
	rc, err := f.Open()
	if err != nil {
		return 0, err
	}
	defer rc.Close()
	w, err := dst.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return 0, errors.New("a file with this path already exists in the set")
		}
		return 0, err
	}
	// Read one byte past each limit to detect a lying header.
	room := min(lim.MaxFileBytes, lim.MaxTotalBytes-total)
	n, err := io.Copy(w, io.LimitReader(rc, room+1))
	cerr := w.Close()
	if err == nil {
		err = cerr
	}
	if err == nil && n > room {
		_ = dst.Remove(target)
		if room < lim.MaxFileBytes {
			return 0, fmt.Errorf("%w: extracted data exceeds %d MiB", ErrZipRefused, lim.MaxTotalBytes>>20)
		}
		return 0, fmt.Errorf("%w: entry %q is larger than its header says", ErrZipRefused, clip(f.Name, 120))
	}
	if err != nil {
		_ = dst.Remove(target)
		return 0, err
	}
	return n, nil
}

// ---- index ------------------------------------------------------------------------

// IndexVersion changes when the index layout changes; an index of another
// version is rebuilt.
const IndexVersion = 2

// DocLink is a link between files of the set (or out of it).
type DocLink struct {
	From     string `json:"from"`
	Line     int    `json:"line"`
	Section  string `json:"section,omitempty"` // anchor of the section holding the link
	Text     string `json:"text,omitempty"`
	Target   string `json:"target"`
	Image    bool   `json:"image,omitempty"`
	Kind     string `json:"kind"` // doc | anchor | external | mail | outside | missing | missing_anchor | reference_missing
	Resolved string `json:"resolved,omitempty"`
	Anchor   string `json:"anchor,omitempty"`
	// Via says how a link that does not resolve literally was matched:
	// "md_for_html" (x.html -> x.md beside it), "basename" (the only file of
	// the set with that name, for docs published flat but kept in folders).
	Via string `json:"via,omitempty"`
}

// DocSection is a section of a Markdown file in the index.
type DocSection struct {
	Ref        string   `json:"ref"` // S<n>: stable within one index, cited by models
	Title      string   `json:"title"`
	Path       []string `json:"path"`
	Level      int      `json:"level"`
	Anchor     string   `json:"anchor,omitempty"`
	StartLine  int      `json:"start_line"`
	EndLine    int      `json:"end_line"`
	Bytes      int64    `json:"bytes"`
	SHA256     string   `json:"sha256"`
	DupOf      string   `json:"dup_of,omitempty"` // ref of an identical earlier section
	Tables     int      `json:"tables,omitempty"`
	CodeBlocks int      `json:"code_blocks,omitempty"`
	Lists      int      `json:"lists,omitempty"`
}

// SensitiveHit is one local sensitivity finding (the value itself is never kept).
type SensitiveHit struct {
	Kind string `json:"kind"`
	Line int    `json:"line"`
}

// DocFile is one file of the set.
type DocFile struct {
	Path      string         `json:"path"`
	Kind      DocKind        `json:"kind"`
	Size      int64          `json:"size_bytes"`
	SHA256    string         `json:"sha256"`
	ModTime   time.Time      `json:"mod_time"`
	DupOf     string         `json:"dup_of,omitempty"` // path of an identical earlier file
	Title     string         `json:"title,omitempty"`
	Lines     int            `json:"lines"`
	Partial   bool           `json:"partial,omitempty"`
	Error     string         `json:"error,omitempty"`
	Sections  []DocSection   `json:"sections,omitempty"`
	Tables    int            `json:"tables,omitempty"`
	Code      int            `json:"code_blocks,omitempty"`
	Diagram   *SVGDoc        `json:"diagram,omitempty"`
	DiagramID string         `json:"diagram_ref,omitempty"` // D<n>
	Sensitive []SensitiveHit `json:"sensitive,omitempty"`
}

// SensitiveKinds lists the distinct kinds found in a file.
func (f DocFile) SensitiveKinds() []string {
	m := map[string]bool{}
	var out []string
	for _, h := range f.Sensitive {
		if !m[h.Kind] {
			m[h.Kind] = true
			out = append(out, h.Kind)
		}
	}
	sort.Strings(out)
	return out
}

// DocIndex is the code-computed index of a documentation set.
type DocIndex struct {
	Version       int        `json:"version"`
	Built         time.Time  `json:"built"`
	Files         []DocFile  `json:"files"`
	Links         []DocLink  `json:"links"`
	Skipped       []ZipSkip  `json:"skipped,omitempty"`
	Sources       []string   `json:"sources"` // uploads the set was built from
	DuplicateSecs int        `json:"duplicate_sections"`
	Stats         IndexStats `json:"stats"`
}

// IndexStats summarizes an index.
type IndexStats struct {
	Markdown       int   `json:"markdown_files"`
	SVG            int   `json:"svg_files"`
	DuplicateFiles int   `json:"duplicate_files"`
	Sections       int   `json:"sections"`
	Links          int   `json:"links"`
	DocLinks       int   `json:"links_between_files"`
	Broken         int   `json:"broken_links"`
	External       int   `json:"external_links"`
	Sensitive      int   `json:"files_flagged_sensitive"`
	Bytes          int64 `json:"bytes"`
}

// FileByPath returns the file at p.
func (x *DocIndex) FileByPath(p string) *DocFile {
	for i := range x.Files {
		if x.Files[i].Path == p {
			return &x.Files[i]
		}
	}
	return nil
}

// SectionByRef returns the file and section of a section ref.
func (x *DocIndex) SectionByRef(ref string) (*DocFile, *DocSection) {
	for i := range x.Files {
		for j := range x.Files[i].Sections {
			if x.Files[i].Sections[j].Ref == ref {
				return &x.Files[i], &x.Files[i].Sections[j]
			}
		}
	}
	return nil, nil
}

// DiagramByRef returns the file of a diagram ref.
func (x *DocIndex) DiagramByRef(ref string) *DocFile {
	for i := range x.Files {
		if x.Files[i].DiagramID == ref {
			return &x.Files[i]
		}
	}
	return nil
}

// SourceRef renders a section or diagram ref as a human source reference:
// path#Lstart-Lend (§ heading path). Unknown refs return "".
func (x *DocIndex) SourceRef(ref string) string {
	if f, s := x.SectionByRef(ref); s != nil {
		return fmt.Sprintf("%s#L%d-L%d (§ %s)", f.Path, s.StartLine, s.EndLine, strings.Join(s.Path, " > "))
	}
	if f := x.DiagramByRef(ref); f != nil {
		return f.Path + " (diagram)"
	}
	return ""
}

// DocSource yields the files of a set for indexing.
type DocSource interface {
	// Walk calls fn for every regular file with its slash path.
	Walk(fn func(p string, info fs.FileInfo) error) error
	Open(p string) (io.ReadCloser, error)
}

// RootSource reads a set from an os.Root without following symlinks.
type RootSource struct{ Root *os.Root }

func (r RootSource) Walk(fn func(string, fs.FileInfo) error) error {
	return fs.WalkDir(r.Root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 || !d.Type().IsRegular() && !d.IsDir() {
			return nil // links and devices are never followed or read
		}
		if d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		return fn(p, info)
	})
}

func (r RootSource) Open(p string) (io.ReadCloser, error) {
	fi, err := r.Root.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	return r.Root.Open(p)
}

// BuildIndex indexes every Markdown and SVG file of src. Parsing is cheap
// and done again; what is expensive (model analysis) is cached by content
// hash by the caller, so an unchanged section is never analyzed twice.
func BuildIndex(src DocSource) (*DocIndex, error) {
	x := &DocIndex{Version: IndexVersion, Built: time.Now().UTC()}
	var paths []string
	infos := map[string]fs.FileInfo{}
	err := src.Walk(func(p string, info fs.FileInfo) error {
		if DocKindForName(p) == "" {
			return nil
		}
		paths = append(paths, p)
		infos[p] = info
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(paths)
	byHash := map[string]string{}
	secByHash := map[string]string{}
	secN, diaN := 0, 0
	docs := map[string]*MDDoc{}
	for _, p := range paths {
		info := infos[p]
		data, err := readAllLimit(src, p, MaxSVGBytes+MaxMarkdownBytes)
		f := DocFile{Path: p, Kind: DocKindForName(p), Size: info.Size(), ModTime: info.ModTime().UTC()}
		if err != nil {
			f.Error = clip(err.Error(), 200)
			x.Files = append(x.Files, f)
			continue
		}
		sum := sha256.Sum256(data)
		f.SHA256 = hex.EncodeToString(sum[:])
		if first, ok := byHash[f.SHA256]; ok {
			f.DupOf = first
		} else {
			byHash[f.SHA256] = p
		}
		switch f.Kind {
		case DocMarkdown:
			d, err := ParseMarkdown(strings.NewReader(string(data)))
			if err != nil {
				f.Error = clip(err.Error(), 200)
				break
			}
			docs[p] = d
			f.Title, f.Lines, f.Partial = d.Title, d.Lines, d.Partial
			f.Tables, f.Code = len(d.Tables), len(d.Code)
			for _, s := range d.Sections {
				secN++
				text := d.Text[s.Offset : s.Offset+s.Length]
				h := sha256.Sum256([]byte(strings.Join(strings.Fields(string(text)), " ")))
				hs := hex.EncodeToString(h[:])
				ds := DocSection{Ref: fmt.Sprintf("S%d", secN), Title: clip(s.Title, 200), Path: clipAll(s.Path, 120), Level: s.Level, Anchor: s.Anchor,
					StartLine: s.StartLine, EndLine: s.EndLine, Bytes: s.Length, SHA256: hs, Tables: s.Tables, CodeBlocks: s.CodeBlocks, Lists: s.Lists}
				if first, ok := secByHash[hs]; ok && s.Length > 0 {
					ds.DupOf = first
					x.DuplicateSecs++
				} else {
					secByHash[hs] = ds.Ref
				}
				f.Sections = append(f.Sections, ds)
			}
			f.Sensitive = ScanSensitive(string(data))
		case DocSVG:
			diaN++
			f.DiagramID = fmt.Sprintf("D%d", diaN)
			f.Diagram = parseSVGBytes(data)
			f.Title = f.Diagram.Title
			f.Lines = strings.Count(string(data), "\n") + 1
			f.Sensitive = ScanSensitive(svgText(f.Diagram))
		}
		x.Files = append(x.Files, f)
	}
	// Links between files.
	present := map[string]*DocFile{}
	byName := nameIndex{}
	for i := range x.Files {
		present[x.Files[i].Path] = &x.Files[i]
		byName.add(x.Files[i].Path)
	}
	for _, f := range x.Files {
		d := docs[f.Path]
		if d == nil {
			continue
		}
		for _, l := range d.Links {
			dl := DocLink{From: f.Path, Line: l.Line, Text: l.Text, Target: l.Target, Image: l.Image, Kind: l.Kind}
			if l.Section >= 0 && l.Section < len(d.Sections) {
				dl.Section = d.Sections[l.Section].Anchor
			}
			switch l.Kind {
			case "anchor":
				_, a := SplitLinkTarget(l.Target)
				dl.Resolved, dl.Anchor = f.Path, a
				if !hasAnchor(&f, a) {
					dl.Kind = "missing_anchor"
				}
			case "relative":
				p, a := SplitLinkTarget(l.Target)
				res, ok := resolveRel(f.Path, p)
				if ok && present[res] == nil && present[strings.TrimSuffix(res, "/")+"/README.md"] == nil {
					if alt, via := byName.lookup(res, present); alt != "" {
						res, dl.Via = alt, via
					}
				}
				switch {
				case !ok:
					dl.Kind = "outside"
				case present[res] != nil:
					dl.Kind, dl.Resolved, dl.Anchor = "doc", res, a
					if a != "" && present[res].Kind == DocMarkdown && !hasAnchor(present[res], a) {
						dl.Kind = "missing_anchor"
					}
				case present[strings.TrimSuffix(res, "/")+"/README.md"] != nil:
					dl.Kind, dl.Resolved, dl.Anchor = "doc", strings.TrimSuffix(res, "/")+"/README.md", a
				default:
					dl.Kind, dl.Resolved = "missing", res
				}
			}
			x.Links = append(x.Links, dl)
		}
	}
	x.stats()
	return x, nil
}

func (x *DocIndex) stats() {
	st := IndexStats{}
	for _, f := range x.Files {
		switch f.Kind {
		case DocMarkdown:
			st.Markdown++
		case DocSVG:
			st.SVG++
		}
		if f.DupOf != "" {
			st.DuplicateFiles++
		}
		if len(f.Sensitive) > 0 {
			st.Sensitive++
		}
		st.Sections += len(f.Sections)
		st.Bytes += f.Size
	}
	for _, l := range x.Links {
		st.Links++
		switch l.Kind {
		case "doc":
			st.DocLinks++
		case "missing", "missing_anchor", "reference_missing":
			st.Broken++
		case "external":
			st.External++
		}
	}
	x.Stats = st
}

func hasAnchor(f *DocFile, a string) bool {
	if a == "" {
		return true
	}
	fa := foldAnchor(a)
	for _, s := range f.Sections {
		// Site generators often transliterate heading ids ("Obciążenie" ->
		// #obciazenie) where GitHub keeps the letters (#obciążenie).
		if s.Anchor == a || foldAnchor(s.Anchor) == fa {
			return true
		}
	}
	return strings.HasPrefix(a, "l") && strings.Trim(a[1:], "0123456789-l") == "" // #L10-L20 line anchors
}

// nameIndex finds files by base name, for documentation published as a flat
// site (pages/x.html, assets/y.svg) but uploaded with its source folders.
type nameIndex map[string][]string

func (n nameIndex) add(p string) {
	k := strings.ToLower(path.Base(p))
	n[k] = append(n[k], p)
}

// lookup maps a link target that does not exist literally: x.html/x.htm to
// x.md (or .markdown) in the same folder, else to the only file of the set
// with that base name. Ambiguous names stay unresolved.
func (n nameIndex) lookup(res string, present map[string]*DocFile) (string, string) {
	ext := strings.ToLower(path.Ext(res))
	var names []string
	if ext == ".html" || ext == ".htm" {
		stem := strings.TrimSuffix(res, path.Ext(res))
		for _, e := range []string{".md", ".markdown"} {
			if present[stem+e] != nil {
				return stem + e, "md_for_html"
			}
			names = append(names, path.Base(stem)+e)
		}
	} else {
		names = append(names, path.Base(res))
	}
	for _, nm := range names {
		if l := n[strings.ToLower(nm)]; len(l) == 1 {
			return l[0], "basename"
		}
	}
	return "", ""
}

var anchorFold = strings.NewReplacer(
	"ą", "a", "ć", "c", "ę", "e", "ł", "l", "ń", "n", "ó", "o", "ś", "s", "ź", "z", "ż", "z",
	"ä", "a", "à", "a", "á", "a", "â", "a", "ã", "a", "å", "a", "č", "c", "ç", "c", "ď", "d",
	"é", "e", "è", "e", "ê", "e", "ë", "e", "ě", "e", "í", "i", "ì", "i", "î", "i", "ï", "i",
	"ň", "n", "ñ", "n", "ö", "o", "ò", "o", "ô", "o", "õ", "o", "ø", "o", "ř", "r", "š", "s",
	"ß", "ss", "ť", "t", "ü", "u", "ù", "u", "ú", "u", "û", "u", "ů", "u", "ý", "y", "ž", "z")

// foldAnchor compares heading anchors without diacritics and separators.
func foldAnchor(a string) string {
	a = anchorFold.Replace(strings.ToLower(a))
	return strings.Map(func(r rune) rune {
		if r == '-' || r == '_' {
			return -1
		}
		return r
	}, a)
}

// resolveRel resolves a relative link of file from; ok=false when it leaves
// the set.
func resolveRel(from, target string) (string, bool) {
	if target == "" {
		return from, true
	}
	if strings.HasPrefix(target, "/") {
		target = strings.TrimPrefix(target, "/") // site-root links mean the set root
	} else {
		target = path.Join(path.Dir(from), target)
	}
	clean := path.Clean(target)
	if clean == ".." || strings.HasPrefix(clean, "../") || clean == "." {
		return "", clean == "."
	}
	return clean, true
}

func readAllLimit(src DocSource, p string, n int64) ([]byte, error) {
	rc, err := src.Open(p)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, n+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > n {
		return nil, errors.New("file too large")
	}
	return b, nil
}

func clipAll(ss []string, n int) []string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = clip(s, n)
	}
	return out
}

func svgText(d *SVGDoc) string {
	var b strings.Builder
	b.WriteString(d.Title + "\n" + d.Desc + "\n")
	for _, l := range d.Labels {
		b.WriteString(l.Text + "\n")
	}
	return b.String()
}

// ---- sensitivity scan ---------------------------------------------------------------

// The scan is local and deterministic. It decides which files may ever reach a
// remote model: a flagged file never does, whatever the policy. It records the
// kind and line of each hit, never the matched value.
var sensitivePatterns = []struct {
	kind string
	re   *regexp.Regexp
}{
	{"private_key", regexp.MustCompile(`-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----`)},
	{"aws_access_key", regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{"github_token", regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{30,}\b`)},
	{"slack_token", regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}\b`)},
	{"api_key_like", regexp.MustCompile(`\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b|\bsk-[A-Za-z0-9_-]{20,}\b`)},
	{"jwt", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)},
	{"credentials_in_url", regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^\s/:@'"]+:[^\s/@'"]{3,}@`)},
	{"secret_assignment", regexp.MustCompile(`(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)\b["']?\s*[:=]\s*["']?[^\s"'<>{}$]{6,}`)},
	{"private_ip", regexp.MustCompile(`\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b`)},
	{"email", regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`)},
	{"classification_marking", regexp.MustCompile(`(?i)\b(?:confidential|strictly confidential|internal use only|restricted|poufne|ściśle tajne|tajne|zastrzeżone|do użytku wewnętrznego)\b`)},
}

// placeholderRE recognizes obvious placeholders that are not secrets.
var placeholderRE = regexp.MustCompile(`(?i)(?:<[^>]*>|\$\{[^}]*\}|x{4,}|\*{4,}|changeme|example|placeholder|your[_-]|dummy|redacted|\.\.\.)`)

// ScanSensitive returns the sensitive hits of a text (at most 200).
func ScanSensitive(text string) []SensitiveHit {
	var out []SensitiveHit
	line := 0
	for _, l := range strings.Split(text, "\n") {
		line++
		for _, p := range sensitivePatterns {
			m := p.re.FindString(l)
			if m == "" {
				continue
			}
			if (p.kind == "secret_assignment" || p.kind == "credentials_in_url") && placeholderRE.MatchString(m) {
				continue
			}
			if p.kind == "email" && placeholderRE.MatchString(m) {
				continue
			}
			out = append(out, SensitiveHit{Kind: p.kind, Line: line})
			if len(out) >= 200 {
				return out
			}
		}
	}
	return out
}

// ---- search ---------------------------------------------------------------------------

// SearchHit is one section (or diagram) matching a query.
type SearchHit struct {
	Ref     string  `json:"ref"`
	Source  string  `json:"source"`
	Score   float64 `json:"score"`
	Snippet string  `json:"snippet"`
}

var wordRE = regexp.MustCompile(`[\p{L}\p{N}_]{2,}`)

func terms(s string) []string {
	ws := wordRE.FindAllString(strings.ToLower(s), -1)
	return ws
}

// SearchText ranks texts (ref -> text) for a query with BM25. It is used for
// questions over several documents: the best sections go to the model.
func SearchText(texts map[string]string, query string, limit int) []SearchHit {
	q := terms(query)
	if len(q) == 0 {
		return nil
	}
	type doc struct {
		ref string
		tf  map[string]int
		n   int
	}
	var docs []doc
	df := map[string]int{}
	var total int
	refs := make([]string, 0, len(texts))
	for r := range texts {
		refs = append(refs, r)
	}
	sort.Strings(refs)
	for _, r := range refs {
		ws := terms(texts[r])
		tf := map[string]int{}
		for _, w := range ws {
			tf[w]++
		}
		for w := range tf {
			df[w]++
		}
		docs = append(docs, doc{ref: r, tf: tf, n: len(ws)})
		total += len(ws)
	}
	if len(docs) == 0 {
		return nil
	}
	avg := float64(total) / float64(len(docs))
	const k1, b = 1.2, 0.75
	var hits []SearchHit
	for _, d := range docs {
		var score float64
		for _, t := range q {
			f := d.tf[t]
			if f == 0 {
				// prefix match for inflected words (auth -> authentication)
				for w, c := range d.tf {
					if len(t) >= 4 && strings.HasPrefix(w, t) {
						f += c
					}
				}
				if f == 0 {
					continue
				}
			}
			idf := math.Log(1 + (float64(len(docs))-float64(df[t])+0.5)/(float64(df[t])+0.5))
			score += idf * float64(f) * (k1 + 1) / (float64(f) + k1*(1-b+b*float64(d.n)/max(avg, 1)))
		}
		if score > 0 {
			hits = append(hits, SearchHit{Ref: d.ref, Score: math.Round(score*100) / 100})
		}
	}
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].Score != hits[j].Score {
			return hits[i].Score > hits[j].Score
		}
		return hits[i].Ref < hits[j].Ref
	})
	if limit > 0 && len(hits) > limit {
		hits = hits[:limit]
	}
	for i := range hits {
		hits[i].Snippet = snippet(texts[hits[i].Ref], q)
	}
	return hits
}

func snippet(text string, q []string) string {
	low := strings.ToLower(text)
	best := 0
	for _, t := range q {
		if i := strings.Index(low, t); i >= 0 {
			best = i
			break
		}
	}
	start := max(0, best-80)
	for start > 0 && !utf8.RuneStart(text[start]) {
		start--
	}
	return clip(text[start:], 240)
}
