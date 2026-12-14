package attachproc

import (
	"bytes"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Markdown parsing. Line based, no HTML rendering, nothing followed: links are
// recorded with their line, never fetched or opened. The document is split by
// its headings into sections that keep their heading path and line range;
// long sections are split into parts at block boundaries (never inside a code
// block or a table), so every part a model reads still names its section and
// lines.

// MaxMarkdownBytes is the largest Markdown file parsed; a larger one is
// parsed up to this size and marked partial.
const MaxMarkdownBytes = 32 << 20

// MarkdownPartBytes is the size above which a section is split into parts.
const MarkdownPartBytes = 12 << 10

// MDSection is one heading and its content up to the next heading of any level.
type MDSection struct {
	Index      int      `json:"index"`
	Level      int      `json:"level"` // 0: text before the first heading
	Title      string   `json:"title"`
	Path       []string `json:"path"` // titles of the enclosing headings, outermost first, this one last
	Anchor     string   `json:"anchor,omitempty"`
	StartLine  int      `json:"start_line"` // 1-based, the heading line
	EndLine    int      `json:"end_line"`   // inclusive
	Offset     int64    `json:"-"`
	Length     int64    `json:"-"`
	Tables     int      `json:"tables,omitempty"`
	CodeBlocks int      `json:"code_blocks,omitempty"`
	Lists      int      `json:"lists,omitempty"`
	Links      int      `json:"links,omitempty"`
	Bytes      int64    `json:"bytes"`
}

// PathString is the heading path joined for display.
func (s MDSection) PathString() string {
	if len(s.Path) == 0 {
		return "(preamble)"
	}
	return strings.Join(s.Path, " > ")
}

// MDPart is a piece of a section, at most about MarkdownPartBytes long.
type MDPart struct {
	Section   int   `json:"section"`
	StartLine int   `json:"start_line"`
	EndLine   int   `json:"end_line"`
	Offset    int64 `json:"-"`
	Length    int64 `json:"-"`
}

// MDLink is one link or image reference found in the text.
type MDLink struct {
	Text    string `json:"text,omitempty"`
	Target  string `json:"target"`
	Line    int    `json:"line"`
	Section int    `json:"section"`
	Image   bool   `json:"image,omitempty"`
	// Kind: anchor (#x in this file), relative (another file), external
	// (scheme or //host), mail, reference_missing (an undefined [ref]).
	Kind string `json:"kind"`
}

// MDTable is one pipe table.
type MDTable struct {
	Line    int      `json:"line"`
	Section int      `json:"section"`
	Columns []string `json:"columns"`
	Rows    int      `json:"rows"`
}

// MDCode is one fenced code block.
type MDCode struct {
	Line    int    `json:"line"`
	Section int    `json:"section"`
	Lang    string `json:"lang,omitempty"`
	Lines   int    `json:"lines"`
}

// MDDoc is a parsed Markdown document.
type MDDoc struct {
	Title       string      `json:"title,omitempty"`
	Lines       int         `json:"lines"`
	FrontMatter bool        `json:"front_matter,omitempty"`
	Partial     bool        `json:"partial,omitempty"`
	Sections    []MDSection `json:"sections"`
	Parts       []MDPart    `json:"-"`
	Links       []MDLink    `json:"links,omitempty"`
	Tables      []MDTable   `json:"tables,omitempty"`
	Code        []MDCode    `json:"code_blocks,omitempty"`
	ListBlocks  int         `json:"list_blocks"`
	Text        []byte      `json:"-"` // the parsed bytes
	lineOffsets []int64
}

// LineText returns lines [from, to] (1-based, inclusive) of the document.
func (d *MDDoc) LineText(from, to int) string {
	if from < 1 {
		from = 1
	}
	if to > d.Lines {
		to = d.Lines
	}
	if from > to || len(d.lineOffsets) == 0 {
		return ""
	}
	start := d.lineOffsets[from-1]
	end := int64(len(d.Text))
	if to < len(d.lineOffsets) {
		end = d.lineOffsets[to]
	}
	return strings.ToValidUTF8(string(d.Text[start:end]), "�")
}

var (
	atxRE        = regexp.MustCompile(`^ {0,3}(#{1,6})(?:[ \t]+(.*?))?(?:[ \t]+#+)?[ \t]*$`)
	setextRE     = regexp.MustCompile(`^ {0,3}(=+|-+)[ \t]*$`)
	fenceRE      = regexp.MustCompile("^ {0,3}(`{3,}|~{3,})[ \t]*([^`\\s]*)")
	listRE       = regexp.MustCompile(`^[ \t]*(?:[-*+]|\d{1,9}[.)])[ \t]+\S`)
	tableSepRE   = regexp.MustCompile(`^[ \t]*\|?[ \t]*:?-{1,}:?[ \t]*(\|[ \t]*:?-{1,}:?[ \t]*)*\|?[ \t]*$`)
	inlineLinkRE = regexp.MustCompile(`(!?)\[((?:[^\[\]]|\[[^\[\]]*\])*)\]\(\s*<?([^\s()<>]*(?:\([^\s()]*\)[^\s()<>]*)*)>?(?:\s+(?:"[^"]*"|'[^']*'|\([^)]*\)))?\s*\)`)
	refLinkRE    = regexp.MustCompile(`(!?)\[((?:[^\[\]]|\[[^\[\]]*\])+)\]\[([^\[\]]*)\]`)
	refDefRE     = regexp.MustCompile(`^ {0,3}\[([^\]]+)\]:\s*<?(\S+?)>?(?:\s+(?:"[^"]*"|'[^']*'|\([^)]*\)))?\s*$`)
	autoLinkRE   = regexp.MustCompile(`<((?:https?|ftp|mailto):[^\s<>]+)>`)
	htmlLinkRE   = regexp.MustCompile(`(?i)<(a|img)\b[^>]*?\b(href|src)\s*=\s*["']([^"']+)["']`)
	codeSpanRE   = regexp.MustCompile("`+[^`]*`+")
	schemeRE     = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*:`)
)

// ParseMarkdown reads at most MaxMarkdownBytes of r and parses it.
func ParseMarkdown(r io.Reader) (*MDDoc, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxMarkdownBytes+1))
	if err != nil {
		return nil, err
	}
	d := &MDDoc{}
	if len(data) > MaxMarkdownBytes {
		data, d.Partial = data[:MaxMarkdownBytes], true
	}
	if err := sniff(data[:min(len(data), sniffBytes)]); err != nil {
		return nil, err
	}
	d.Text = data // a BOM stays in the bytes (offsets are file offsets); splitLines hides it
	d.parse()
	return d, nil
}

type mdLine struct {
	text  string
	start int64
	end   int64 // offset after the line terminator
}

func splitLines(data []byte) []mdLine {
	var out []mdLine
	var off int64
	for len(data) > 0 {
		i := bytes.IndexByte(data, '\n')
		var raw []byte
		if i < 0 {
			raw, data = data, nil
		} else {
			raw, data = data[:i+1], data[i+1:]
		}
		t := strings.TrimRight(string(raw), "\r\n")
		if off == 0 {
			t = strings.TrimPrefix(t, "\uFEFF")
		}
		out = append(out, mdLine{text: strings.ToValidUTF8(t, "�"), start: off, end: off + int64(len(raw))})
		off += int64(len(raw))
	}
	return out
}

// line kinds used for section splitting
const (
	lkText = iota
	lkBlank
	lkCode // inside or delimiting a fenced code block
	lkTable
)

func (d *MDDoc) parse() {
	lines := splitLines(d.Text)
	d.Lines = len(lines)
	d.lineOffsets = make([]int64, len(lines))
	for i, l := range lines {
		d.lineOffsets[i] = l.start
	}
	kinds := make([]int, len(lines))
	refs := map[string]string{}
	anchors := map[string]int{}

	// Front matter: a leading --- ... --- (or ...) block is metadata, not text.
	first := 0
	if len(lines) > 0 && strings.TrimSpace(lines[0].text) == "---" {
		for i := 1; i < len(lines) && i < 200; i++ {
			if t := strings.TrimSpace(lines[i].text); t == "---" || t == "..." {
				d.FrontMatter = true
				for j := 0; j <= i; j++ {
					kinds[j] = lkCode
				}
				first = i + 1
				break
			}
		}
	}

	type pendingLink struct {
		line, section int
		image         bool
		text, ref     string
	}
	var pending []pendingLink
	sec := -1
	var path []string
	var levels []int
	newSection := func(level int, title string, line int) {
		title = strings.TrimSpace(title)
		for len(levels) > 0 && levels[len(levels)-1] >= level {
			levels, path = levels[:len(levels)-1], path[:len(path)-1]
		}
		levels, path = append(levels, level), append(path, title)
		slug := mdAnchor(title)
		if n, ok := anchors[slug]; ok {
			anchors[slug] = n + 1
			slug = fmt.Sprintf("%s-%d", slug, n+1)
		} else {
			anchors[slug] = 0
		}
		d.Sections = append(d.Sections, MDSection{Index: len(d.Sections), Level: level, Title: title,
			Path: append([]string(nil), path...), Anchor: slug, StartLine: line})
		sec = len(d.Sections) - 1
		if d.Title == "" && level == 1 {
			d.Title = title
		}
	}
	ensure := func(line int) {
		if sec < 0 {
			d.Sections = append(d.Sections, MDSection{Index: 0, Level: 0, Title: "(preamble)", StartLine: line})
			sec = 0
		}
	}

	inFence, fenceChar, fenceLen := false, byte(0), 0
	inList := false
	for i := first; i < len(lines); i++ {
		t := lines[i].text
		ln := i + 1
		if inFence {
			kinds[i] = lkCode
			if m := fenceRE.FindStringSubmatch(t); m != nil && m[1][0] == fenceChar && len(m[1]) >= fenceLen && strings.TrimSpace(t[strings.Index(t, m[1])+len(m[1]):]) == "" {
				inFence = false
			}
			continue
		}
		if m := fenceRE.FindStringSubmatch(t); m != nil {
			ensure(ln)
			inFence, fenceChar, fenceLen = true, m[1][0], len(m[1])
			kinds[i] = lkCode
			lang := strings.ToLower(strings.TrimSpace(m[2]))
			n := 0
			for j := i + 1; j < len(lines); j++ {
				if mm := fenceRE.FindStringSubmatch(lines[j].text); mm != nil && mm[1][0] == fenceChar && len(mm[1]) >= fenceLen {
					break
				}
				n++
			}
			d.Code = append(d.Code, MDCode{Line: ln, Section: sec, Lang: clip(lang, 40), Lines: n})
			d.Sections[sec].CodeBlocks++
			inList = false
			continue
		}
		if strings.TrimSpace(t) == "" {
			kinds[i] = lkBlank
			inList = false
			continue
		}
		if m := atxRE.FindStringSubmatch(t); m != nil {
			newSection(len(m[1]), m[2], ln)
			inList = false
			continue
		}
		// Setext heading: a paragraph line followed by === or ---. A --- after
		// a blank line is a thematic break, and after a table or list it is not
		// a heading either.
		if i+1 < len(lines) && kinds[i] == lkText && !listRE.MatchString(t) && !strings.Contains(t, "|") {
			if m := setextRE.FindStringSubmatch(lines[i+1].text); m != nil {
				prevBlank := i == first || kinds[i-1] == lkBlank || kinds[i-1] == lkCode
				if prevBlank || m[1][0] == '=' {
					level := 1
					if m[1][0] == '-' {
						level = 2
					}
					newSection(level, strings.TrimSpace(t), ln)
					kinds[i+1] = lkCode // the underline is not text
					i++
					inList = false
					continue
				}
			}
		}
		ensure(ln)
		// Pipe table: a header row followed by a delimiter row.
		if strings.Contains(t, "|") && i+1 < len(lines) && tableSepRE.MatchString(lines[i+1].text) && strings.Contains(lines[i+1].text, "-") {
			cols := splitTableRow(t)
			rows := 0
			kinds[i], kinds[i+1] = lkTable, lkTable
			j := i + 2
			for ; j < len(lines) && strings.TrimSpace(lines[j].text) != "" && strings.Contains(lines[j].text, "|"); j++ {
				kinds[j] = lkTable
				rows++
				d.scanLinks(lines[j].text, j+1, sec, refs, func(text, ref string, image bool) {
					pending = append(pending, pendingLink{line: j + 1, section: sec, image: image, text: text, ref: ref})
				})
			}
			for k := range cols {
				cols[k] = clip(cols[k], maxExample)
			}
			if len(cols) > 40 {
				cols = cols[:40]
			}
			d.Tables = append(d.Tables, MDTable{Line: ln, Section: sec, Columns: cols, Rows: rows})
			d.Sections[sec].Tables++
			d.scanLinks(t, ln, sec, refs, func(text, ref string, image bool) {
				pending = append(pending, pendingLink{line: ln, section: sec, image: image, text: text, ref: ref})
			})
			i = j - 1
			inList = false
			continue
		}
		if m := refDefRE.FindStringSubmatch(t); m != nil {
			refs[strings.ToLower(strings.Join(strings.Fields(m[1]), " "))] = m[2]
			continue
		}
		if listRE.MatchString(t) {
			if !inList {
				d.ListBlocks++
				d.Sections[sec].Lists++
			}
			inList = true
		}
		d.scanLinks(t, ln, sec, refs, func(text, ref string, image bool) {
			pending = append(pending, pendingLink{line: ln, section: sec, image: image, text: text, ref: ref})
		})
	}
	if len(d.Sections) == 0 {
		d.Sections = append(d.Sections, MDSection{Level: 0, Title: "(preamble)", StartLine: 1})
	}
	// Reference-style links resolve against definitions anywhere in the file.
	for _, p := range pending {
		target, ok := refs[strings.ToLower(strings.Join(strings.Fields(p.ref), " "))]
		l := MDLink{Text: p.text, Target: target, Line: p.line, Section: p.section, Image: p.image}
		if ok {
			l.Kind = linkKind(target)
		} else {
			l.Kind, l.Target = "reference_missing", "["+p.ref+"]"
		}
		d.Links = append(d.Links, l)
		d.Sections[p.section].Links++
	}
	// Section ranges.
	for k := range d.Sections {
		s := &d.Sections[k]
		end := d.Lines
		if k+1 < len(d.Sections) {
			end = d.Sections[k+1].StartLine - 1
		}
		if end < s.StartLine {
			end = s.StartLine
		}
		s.EndLine = end
		s.Offset = d.lineOffsets[min(s.StartLine, max(d.Lines, 1))-1]
		if d.Lines == 0 {
			s.Offset = 0
		}
		e := int64(len(d.Text))
		if end < d.Lines {
			e = d.lineOffsets[end]
		}
		s.Length = e - s.Offset
		s.Bytes = s.Length
	}
	if d.Lines == 0 {
		d.Sections[0].EndLine = 0
	}
	d.Links = sortLinks(d.Links)
	d.split(lines, kinds)
}

// split cuts sections into parts of about MarkdownPartBytes at blank lines
// outside code blocks and tables; a single oversized block is cut at a line.
func (d *MDDoc) split(lines []mdLine, kinds []int) {
	for _, s := range d.Sections {
		if d.Lines == 0 {
			break
		}
		start := s.StartLine
		var size int64
		lastBreak := 0 // last line (1-based) after which a cut is allowed
		for ln := s.StartLine; ln <= s.EndLine; ln++ {
			l := lines[ln-1]
			size += l.end - l.start
			if kinds[ln-1] == lkBlank {
				lastBreak = ln
			}
			if size < MarkdownPartBytes || ln == s.EndLine {
				continue
			}
			cut := ln
			if lastBreak >= start {
				cut = lastBreak
			}
			d.addPart(s.Index, start, cut, lines)
			start = cut + 1
			size = 0
			for k := start; k <= ln; k++ {
				size += lines[k-1].end - lines[k-1].start
			}
			lastBreak = 0
		}
		if start <= s.EndLine {
			d.addPart(s.Index, start, s.EndLine, lines)
		}
	}
}

func (d *MDDoc) addPart(sec, from, to int, lines []mdLine) {
	off := lines[from-1].start
	d.Parts = append(d.Parts, MDPart{Section: sec, StartLine: from, EndLine: to, Offset: off, Length: lines[to-1].end - off})
}

// scanLinks finds inline, reference, auto and HTML links of one line, outside
// code spans. Reference links are reported through ref for later resolution.
func (d *MDDoc) scanLinks(line string, ln, sec int, refs map[string]string, ref func(text, ref string, image bool)) {
	t := codeSpanRE.ReplaceAllStringFunc(line, func(s string) string { return strings.Repeat(" ", len(s)) })
	add := func(text, target string, image bool) {
		if target == "" {
			return
		}
		d.Links = append(d.Links, MDLink{Text: clip(text, maxExample), Target: clip(target, 500), Line: ln, Section: sec, Image: image, Kind: linkKind(target)})
		d.Sections[sec].Links++
	}
	for _, m := range inlineLinkRE.FindAllStringSubmatch(t, -1) {
		add(m[2], m[3], m[1] == "!")
	}
	for _, m := range refLinkRE.FindAllStringSubmatch(t, -1) {
		key := m[3]
		if key == "" {
			key = m[2]
		}
		ref(clip(m[2], maxExample), key, m[1] == "!")
	}
	for _, m := range autoLinkRE.FindAllStringSubmatch(t, -1) {
		add(m[1], m[1], false)
	}
	for _, m := range htmlLinkRE.FindAllStringSubmatch(t, -1) {
		add("", m[3], strings.EqualFold(m[1], "img"))
	}
}

func splitTableRow(t string) []string {
	t = strings.TrimSpace(t)
	t = strings.TrimPrefix(t, "|")
	t = strings.TrimSuffix(t, "|")
	parts := strings.Split(t, "|")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

func linkKind(target string) string {
	switch {
	case strings.HasPrefix(target, "#"):
		return "anchor"
	case strings.HasPrefix(strings.ToLower(target), "mailto:"):
		return "mail"
	case strings.HasPrefix(target, "//") || schemeRE.MatchString(target):
		return "external"
	}
	return "relative"
}

// mdAnchor is the GitHub-style anchor of a heading.
func mdAnchor(title string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(title) {
		switch {
		case unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '-':
			b.WriteRune(r)
		case r == ' ':
			b.WriteByte('-')
		}
	}
	return b.String()
}

// SplitLinkTarget separates a relative link into its decoded path and anchor.
func SplitLinkTarget(target string) (path, anchor string) {
	if i := strings.IndexByte(target, '#'); i >= 0 {
		target, anchor = target[:i], target[i+1:]
	}
	if i := strings.IndexByte(target, '?'); i >= 0 {
		target = target[:i]
	}
	if p, err := url.PathUnescape(target); err == nil {
		target = p
	}
	if a, err := url.PathUnescape(anchor); err == nil {
		anchor = a
	}
	return target, strings.ToLower(anchor)
}

func sortLinks(ls []MDLink) []MDLink {
	// insertion order is per line except reference links appended last
	for i := 1; i < len(ls); i++ {
		for j := i; j > 0 && ls[j].Line < ls[j-1].Line; j-- {
			ls[j], ls[j-1] = ls[j-1], ls[j]
		}
	}
	return ls
}

// ---- analyzer integration -------------------------------------------------------

// markdown profiles a Markdown file for analyze_attachment: one record per
// section part, chunks aligned to sections, the outline as structure.
func (a *analyzer) markdown() error {
	d, err := ParseMarkdown(a.br)
	if err != nil {
		return err
	}
	a.p.Partial = d.Partial
	a.p.RecordUnit = "section part"
	for _, part := range d.Parts {
		a.record(part.Offset, part.Offset+part.Length)
		s := d.Sections[part.Section]
		text := d.Text[part.Offset : part.Offset+part.Length]
		if !utf8.Valid(text) {
			a.p.InvalidUTF8++
		}
		key := strings.Join(strings.Fields(string(text)), " ")
		header := fmt.Sprintf("[§ %s | lines %d-%d]\n", s.PathString(), part.StartLine, part.EndLine)
		a.dd.add([]byte(key), func() string { return header + strings.ToValidUTF8(string(text), "�") })
	}
	a.closeChunk()
	outline := make([]map[string]any, 0, len(d.Sections))
	for _, s := range d.Sections {
		outline = append(outline, map[string]any{"level": s.Level, "title": clip(s.Title, maxExample), "lines": fmt.Sprintf("%d-%d", s.StartLine, s.EndLine),
			"anchor": s.Anchor, "tables": s.Tables, "code_blocks": s.CodeBlocks, "lists": s.Lists, "links": s.Links})
	}
	kinds := map[string]int{}
	for _, l := range d.Links {
		kinds[l.Kind]++
	}
	langs := newCounter(64)
	for _, c := range d.Code {
		lang := c.Lang
		if lang == "" {
			lang = "(none)"
		}
		langs.add(lang)
	}
	a.p.Structure = map[string]any{
		"title":        d.Title,
		"front_matter": d.FrontMatter,
		"sections":     outline,
		"tables":       d.Tables,
		"code_langs":   langs.top(20),
		"list_blocks":  d.ListBlocks,
		"link_kinds":   kinds,
		"links":        firstLinks(d.Links, 60),
	}
	return nil
}

func firstLinks(ls []MDLink, n int) []MDLink {
	if len(ls) > n {
		return ls[:n]
	}
	return ls
}
