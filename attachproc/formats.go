package attachproc

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ---- JSON paths ---------------------------------------------------------------

// PathView is the statistics of one JSON path ($.a.b[] style).
type PathView struct {
	Path    string           `json:"path"`
	Count   int64            `json:"count"`
	Types   map[string]int64 `json:"types"`
	Min     *float64         `json:"min,omitempty"`
	Max     *float64         `json:"max,omitempty"`
	Example string           `json:"example,omitempty"`
}

type pathStats struct {
	m        map[string]*PathView
	order    []string
	overflow bool
}

func newPathStats() *pathStats { return &pathStats{m: map[string]*PathView{}} }

func (ps *pathStats) add(path, typ, example string, num *float64) {
	v, ok := ps.m[path]
	if !ok {
		if len(ps.m) >= maxPaths {
			ps.overflow = true
			return
		}
		v = &PathView{Path: path, Types: map[string]int64{}}
		ps.m[path] = v
		ps.order = append(ps.order, path)
	}
	v.Count++
	v.Types[typ]++
	if v.Example == "" && example != "" {
		v.Example = clip(example, maxExample)
	}
	if num != nil && !math.IsNaN(*num) && !math.IsInf(*num, 0) {
		if v.Min == nil || *num < *v.Min {
			x := *num
			v.Min = &x
		}
		if v.Max == nil || *num > *v.Max {
			x := *num
			v.Max = &x
		}
	}
}

func extendPath(path, seg string) string {
	if len(path) > 200 {
		return path
	}
	return path + seg
}

// walkValue records a decoded value and its descendants.
func (ps *pathStats) walkValue(path string, v any) {
	switch x := v.(type) {
	case map[string]any:
		ps.add(path, "object", "", nil)
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			ps.walkValue(extendPath(path, "."+k), x[k])
		}
	case []any:
		ps.add(path, "array", "", nil)
		for _, e := range x {
			ps.walkValue(extendPath(path, "[]"), e)
		}
	case string:
		ps.add(path, "string", x, nil)
	case json.Number:
		f, err := x.Float64()
		if err != nil {
			ps.add(path, "number", x.String(), nil)
		} else {
			ps.add(path, "number", x.String(), &f)
		}
	case bool:
		ps.add(path, "bool", strconv.FormatBool(x), nil)
	case nil:
		ps.add(path, "null", "", nil)
	}
}

// walkTokens records a value read token by token (memory O(depth)); used for
// top-level objects whose members are not record arrays.
func (ps *pathStats) walkTokens(dec *json.Decoder, tok json.Token, path string) error {
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			ps.add(path, "object", "", nil)
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return err
				}
				key, _ := kt.(string)
				vt, err := dec.Token()
				if err != nil {
					return err
				}
				if err := ps.walkTokens(dec, vt, extendPath(path, "."+key)); err != nil {
					return err
				}
			}
			_, err := dec.Token() // '}'
			return err
		case '[':
			ps.add(path, "array", "", nil)
			for dec.More() {
				vt, err := dec.Token()
				if err != nil {
					return err
				}
				if err := ps.walkTokens(dec, vt, extendPath(path, "[]")); err != nil {
					return err
				}
			}
			_, err := dec.Token() // ']'
			return err
		}
	case string:
		ps.add(path, "string", t, nil)
	case json.Number:
		f, err := t.Float64()
		if err != nil {
			ps.add(path, "number", t.String(), nil)
		} else {
			ps.add(path, "number", t.String(), &f)
		}
	case bool:
		ps.add(path, "bool", strconv.FormatBool(t), nil)
	case nil:
		ps.add(path, "null", "", nil)
	}
	return nil
}

func (ps *pathStats) view() map[string]any {
	out := make([]PathView, 0, len(ps.order))
	for _, p := range ps.order {
		out = append(out, *ps.m[p])
	}
	return map[string]any{"paths": out, "paths_truncated": ps.overflow}
}

func decodeNumberAware(raw []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	if d.More() {
		return nil, errors.New("trailing data after JSON value")
	}
	return v, nil
}

// ---- JSON -----------------------------------------------------------------------

func (a *analyzer) json() error {
	a.cr.limit = true
	dec := json.NewDecoder(a.br)
	dec.UseNumber()
	ps := newPathStats()
	st := map[string]any{}
	a.p.Structure = st
	a.p.RecordUnit = "document"
	tok, err := dec.Token()
	if err != nil {
		a.addError("invalid JSON at the start: %v", err)
		a.p.Partial = true
		return nil
	}
	delim, isDelim := tok.(json.Delim)
	switch {
	case isDelim && delim == '[':
		st["top_level"] = "array"
		a.p.RecordUnit = "array element"
		a.p.JSONArray = true
		if a.jsonArray(dec, "$", ps) {
			_, _ = dec.Token() // ']'
		}
	case isDelim && delim == '{':
		st["top_level"] = "object"
		var members []map[string]any
		var arrays []string
		ok := true
		for ok && dec.More() {
			a.cr.mark = a.cr.n
			kt, err := dec.Token()
			if err != nil {
				a.addError("object key: %v", err)
				a.p.Partial, ok = true, false
				break
			}
			key, _ := kt.(string)
			vt, err := dec.Token()
			if err != nil {
				a.addError("value of %q: %v", key, err)
				a.p.Partial, ok = true, false
				break
			}
			path := extendPath("$", "."+key)
			if d, isD := vt.(json.Delim); isD && d == '[' {
				before := a.p.Records
				ps.add(path, "array", "", nil)
				ok = a.jsonArray(dec, path, ps)
				if ok {
					_, _ = dec.Token() // ']'
				}
				if len(members) < 100 {
					members = append(members, map[string]any{"key": key, "type": "array", "length": a.p.Records - before})
				}
				arrays = append(arrays, path)
				continue
			}
			// Token walking holds O(depth) memory: a large non-array member
			// needs no per-record limit.
			a.cr.limit = false
			err = ps.walkTokens(dec, vt, path)
			a.cr.limit = true
			if err != nil {
				a.addError("value of %q: %v", key, err)
				a.p.Partial, ok = true, false
				break
			}
			if len(members) < 100 {
				members = append(members, map[string]any{"key": key, "type": jsonTokenType(vt)})
			}
		}
		st["members"] = members
		if len(arrays) > 0 {
			a.p.JSONArray = true
			a.p.RecordUnit = "array element (" + strings.Join(arrays, ", ") + ")"
		} else {
			a.p.Records = 1
			a.dd.add([]byte("document"), func() string { return "" })
		}
	default:
		st["top_level"] = jsonTokenType(tok)
		a.p.Records = 1
	}
	if a.p.ParseErrors == 0 {
		if _, err := dec.Token(); err != io.EOF {
			a.addError("data after the top-level JSON value (is this JSON Lines? use the .jsonl extension)")
		}
	}
	for k, v := range ps.view() {
		st[k] = v
	}
	return nil
}

func jsonTokenType(t json.Token) string {
	switch x := t.(type) {
	case json.Delim:
		if x == '{' {
			return "object"
		}
		return "array"
	case string:
		return "string"
	case json.Number, float64:
		return "number"
	case bool:
		return "bool"
	}
	return "null"
}

// jsonArray reads the elements of an array whose '[' was just consumed: every
// element is one record. It returns false when parsing had to stop.
func (a *analyzer) jsonArray(dec *json.Decoder, path string, ps *pathStats) bool {
	prevEnd := dec.InputOffset()
	elem := extendPath(path, "[]")
	defer a.closeChunk()
	for n := 0; dec.More(); n++ {
		a.cr.mark = a.cr.n
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			a.addError("element %d of %s: %v", n, path, err)
			a.p.Partial = true
			return false
		}
		end := dec.InputOffset()
		a.record(prevEnd, end)
		prevEnd = end
		if !utf8.Valid(raw) {
			a.p.InvalidUTF8++
		}
		v, err := decodeNumberAware(raw)
		if err != nil {
			a.addError("element %d of %s: %v", n, path, err)
			continue
		}
		ps.walkValue(elem, v)
		canon, _ := json.Marshal(v) // map keys sorted: key order does not hide a duplicate
		a.dd.add(canon, func() string { return string(raw) })
	}
	return true
}

// ---- JSON Lines ---------------------------------------------------------------

func (a *analyzer) jsonl() error {
	lr := &lineReader{br: a.br}
	ps := newPathStats()
	a.p.RecordUnit = "line"
	var lineNo int64
	for {
		line, start, end, err := lr.next()
		if err != nil {
			break
		}
		lineNo++
		t := bytes.TrimSpace(line)
		if len(t) == 0 {
			continue
		}
		a.record(start, end)
		if !utf8.Valid(t) {
			a.p.InvalidUTF8++
		}
		v, err := decodeNumberAware(t)
		if err != nil {
			a.addError("line %d: %v", lineNo, err)
			a.dd.add(t, func() string { return string(t) })
			continue
		}
		ps.walkValue("$", v)
		canon, _ := json.Marshal(v)
		a.dd.add(canon, func() string { return string(t) })
	}
	a.closeChunk()
	a.p.Structure = ps.view()
	return nil
}

// ---- CSV ---------------------------------------------------------------------------

// ColumnView is the statistics of one CSV column.
type ColumnView struct {
	Name     string   `json:"name"`
	Type     string   `json:"inferred_type"`
	NonEmpty int64    `json:"non_empty"`
	Empty    int64    `json:"empty"`
	Numeric  int64    `json:"numeric"`
	Min      *float64 `json:"min,omitempty"`
	Max      *float64 `json:"max,omitempty"`
	Distinct string   `json:"distinct"`
	MaxLen   int      `json:"max_len"`
	Top      []KV     `json:"top_values,omitempty"`
}

type colAcc struct {
	v      ColumnView
	values *counter
	dates  int64
}

var dateRE = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}(:\d{2})?)?`)

func (c *colAcc) add(s string) {
	s = strings.TrimSpace(s)
	if s == "" {
		c.v.Empty++
		return
	}
	c.v.NonEmpty++
	if l := utf8.RuneCountInString(s); l > c.v.MaxLen {
		c.v.MaxLen = l
	}
	if f, err := strconv.ParseFloat(strings.ReplaceAll(s, ",", "."), 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
		c.v.Numeric++
		if c.v.Min == nil || f < *c.v.Min {
			x := f
			c.v.Min = &x
		}
		if c.v.Max == nil || f > *c.v.Max {
			x := f
			c.v.Max = &x
		}
	} else if dateRE.MatchString(s) {
		c.dates++
	}
	c.values.add(clip(s, maxExample))
}

func (c *colAcc) view() ColumnView {
	v := c.v
	switch {
	case v.NonEmpty == 0:
		v.Type = "empty"
	case v.Numeric == v.NonEmpty:
		v.Type = "number"
	case c.dates == v.NonEmpty:
		v.Type = "date"
	case v.Numeric*10 >= v.NonEmpty*9:
		v.Type = "mostly number"
	default:
		v.Type = "string"
	}
	if c.values.overflow {
		v.Distinct = fmt.Sprintf(">=%d", maxDistinct)
	} else {
		v.Distinct = strconv.Itoa(len(c.values.m))
	}
	v.Top = c.values.top(5)
	return v
}

func detectDelimiter(name string, head []byte) rune {
	if strings.HasSuffix(strings.ToLower(name), ".tsv") {
		return '\t'
	}
	first := head
	if i := bytes.IndexByte(head, '\n'); i >= 0 {
		first = head[:i]
	}
	best, bestN := ',', 0
	for _, d := range []rune{',', ';', '\t', '|'} {
		if n := bytes.Count(first, []byte(string(d))); n > bestN {
			best, bestN = d, n
		}
	}
	return best
}

func (a *analyzer) csv() error {
	head, _ := a.br.Peek(sniffBytes)
	delim := detectDelimiter(a.p.Name, head)
	r := csv.NewReader(a.br)
	r.Comma = delim
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	r.ReuseRecord = true
	a.cr.limit = true
	a.p.RecordUnit = "row"
	st := map[string]any{"delimiter": string(delim)}
	a.p.Structure = st
	header, err := r.Read()
	if err != nil {
		if err != io.EOF {
			a.addError("header: %v", err)
			a.p.Partial = true
		}
		return nil
	}
	header = append([]string(nil), header...)
	if len(header) > 0 {
		header[0] = strings.TrimPrefix(header[0], "\uFEFF")
	}
	headerEnd := r.InputOffset()
	if int(headerEnd) <= len(head) {
		a.p.CSVHeader = strings.TrimRight(string(head[:headerEnd]), "\r\n")
	} else {
		a.p.CSVHeader = strings.Join(header, string(delim))
	}
	cols := make([]*colAcc, 0, min(len(header), maxColumns))
	for i := 0; i < len(header) && i < maxColumns; i++ {
		cols = append(cols, &colAcc{v: ColumnView{Name: clip(header[i], maxExample)}, values: newCounter(maxDistinct)})
	}
	var widthMismatch int64
	prev := headerEnd
	var keyBuf strings.Builder
	for row := int64(1); ; row++ {
		a.cr.mark = a.cr.n
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			var pe *csv.ParseError
			if errors.As(err, &pe) && !errors.Is(err, errRecordTooLarge) {
				a.addError("row %d: %v", row, err)
				prev = r.InputOffset()
				continue
			}
			a.addError("row %d: %v", row, err)
			a.p.Partial = true
			break
		}
		end := r.InputOffset()
		a.record(prev, end)
		prev = end
		if len(rec) != len(header) {
			widthMismatch++
		}
		keyBuf.Reset()
		valid := true
		for i, v := range rec {
			if i < len(cols) {
				cols[i].add(v)
			}
			if !utf8.ValidString(v) {
				valid = false
			}
			keyBuf.WriteString(strings.TrimSpace(v))
			keyBuf.WriteByte(0x1f)
		}
		if !valid {
			a.p.InvalidUTF8++
		}
		a.dd.add([]byte(keyBuf.String()), func() string { return strings.Join(rec, string(delim)) })
	}
	a.closeChunk()
	views := make([]ColumnView, 0, len(cols))
	for _, c := range cols {
		views = append(views, c.view())
	}
	st["columns"] = views
	st["column_count"] = len(header)
	st["columns_truncated"] = len(header) > maxColumns
	st["rows_with_other_width"] = widthMismatch
	return nil
}

// ---- XML ------------------------------------------------------------------------

func (a *analyzer) xml() error {
	dec := xml.NewDecoder(a.br)
	dec.Strict = true
	// No Entity map and no CharsetReader: only the five predefined entities are
	// expanded, nothing external is ever fetched, non-UTF-8 encodings are refused.
	a.cr.limit = true
	elems := newCounter(maxPaths)
	attrs := newCounter(maxPaths)
	st := map[string]any{}
	a.p.Structure = st
	var root string
	depth, maxDepth := 0, 0
	var textNodes int64
	var childStart int64
	var canon bytes.Buffer
	dtd := false
	for {
		before := dec.InputOffset()
		if depth <= 1 {
			a.cr.mark = a.cr.n
		}
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			a.addError("%v", err)
			a.p.Partial = true
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			name := xmlName(t.Name)
			if depth == 0 && root == "" {
				root = name
			}
			if depth == 1 {
				childStart = before
				canon.Reset()
			}
			depth++
			maxDepth = max(maxDepth, depth)
			elems.add(name)
			if depth >= 2 && canon.Len() < maxLineKeep {
				canon.WriteString("<" + name)
				as := make([]string, 0, len(t.Attr))
				for _, at := range t.Attr {
					as = append(as, xmlName(at.Name)+"="+at.Value)
				}
				sort.Strings(as)
				for _, s := range as {
					canon.WriteString(" " + s)
				}
				canon.WriteByte('>')
			}
			for _, at := range t.Attr {
				attrs.add(name + "@" + xmlName(at.Name))
			}
		case xml.EndElement:
			depth--
			if depth >= 1 && canon.Len() < maxLineKeep {
				canon.WriteString("</" + xmlName(t.Name) + ">")
			}
			if depth == 1 {
				end := dec.InputOffset()
				a.record(childStart, end)
				key := append([]byte(nil), canon.Bytes()...)
				a.dd.add(key, func() string { return string(key) })
			}
		case xml.CharData:
			txt := bytes.TrimSpace(t)
			if len(txt) > 0 {
				textNodes++
				if depth >= 2 && canon.Len() < maxLineKeep {
					canon.Write(txt)
				}
			}
		case xml.Directive:
			if bytes.Contains(t, []byte("DOCTYPE")) || bytes.Contains(t, []byte("ENTITY")) {
				dtd = true
			}
		}
	}
	a.closeChunk()
	a.p.RecordUnit = "child element of <" + root + ">"
	st["root"] = root
	st["max_depth"] = maxDepth
	st["text_nodes"] = textNodes
	st["elements"] = elems.top(40)
	st["elements_truncated"] = elems.overflow || len(elems.m) > 40
	st["attributes"] = attrs.top(40)
	if dtd {
		st["dtd_note"] = "the file declares a DOCTYPE/ENTITY; declarations are ignored, nothing external is loaded"
	}
	return nil
}

func xmlName(n xml.Name) string {
	if n.Space == "" {
		return n.Local
	}
	return n.Space + ":" + n.Local
}

// ---- text and logs ------------------------------------------------------------

var (
	levelRE  = regexp.MustCompile(`(?i)\b(TRACE|DEBUG|INFO|NOTICE|WARN|WARNING|ERROR|ERR|CRIT|CRITICAL|FATAL|PANIC|ALERT|EMERG)\b`)
	tsRE     = regexp.MustCompile(`\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}`)
	uuidRE   = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	ipRE     = regexp.MustCompile(`\b\d{1,3}(\.\d{1,3}){3}(:\d+)?\b`)
	hexRE    = regexp.MustCompile(`(?i)\b(0x)?[0-9a-f]{8,}\b`)
	numRE    = regexp.MustCompile(`\d+`)
	levelMap = map[string]string{"WARNING": "WARN", "ERR": "ERROR", "CRITICAL": "CRIT"}
)

// logTemplate replaces variable parts so lines of one kind group together.
func logTemplate(s string) string {
	s = tsRE.ReplaceAllString(s, "<TS>")
	s = uuidRE.ReplaceAllString(s, "<UUID>")
	s = ipRE.ReplaceAllString(s, "<IP>")
	s = hexRE.ReplaceAllString(s, "<HEX>")
	s = numRE.ReplaceAllString(s, "<N>")
	return clip(s, maxPreview)
}

func (a *analyzer) text(isLog bool) error {
	lr := &lineReader{br: a.br}
	a.p.RecordUnit = "non-empty line"
	var words, chars, empty, maxLen, totalLen, tsLines int64
	var tsFirst, tsLast string
	levels := newCounter(32)
	templates := newCounter(maxTemplates)
	var errorSamples []string
	for {
		line, start, end, err := lr.next()
		if err != nil {
			break
		}
		t := bytes.TrimSpace(line)
		if len(t) == 0 {
			empty++
			continue
		}
		a.record(start, end)
		if !utf8.Valid(t) {
			a.p.InvalidUTF8++
		}
		s := strings.ToValidUTF8(string(t), "�")
		n := int64(utf8.RuneCountInString(s))
		chars += n
		totalLen += n
		maxLen = max(maxLen, n)
		words += int64(len(strings.Fields(s)))
		a.dd.add(t, func() string { return s })
		if !isLog {
			continue
		}
		if m := levelRE.FindString(s); m != "" {
			lv := strings.ToUpper(m)
			if v, ok := levelMap[lv]; ok {
				lv = v
			}
			levels.add(lv)
			if (lv == "ERROR" || lv == "FATAL" || lv == "CRIT" || lv == "PANIC" || lv == "ALERT" || lv == "EMERG") && len(errorSamples) < 5 {
				errorSamples = append(errorSamples, clip(s, maxPreview))
			}
		}
		if ts := tsRE.FindString(s); ts != "" {
			tsLines++
			ts = strings.Replace(ts, " ", "T", 1)
			if tsFirst == "" || ts < tsFirst {
				tsFirst = ts
			}
			if ts > tsLast {
				tsLast = ts
			}
		}
		templates.add(logTemplate(s))
	}
	a.closeChunk()
	st := map[string]any{
		"words":           words,
		"characters":      chars,
		"empty_lines":     empty,
		"max_line_length": maxLen,
	}
	if a.p.Records > 0 {
		st["avg_line_length"] = totalLen / a.p.Records
	}
	if isLog {
		st["levels"] = levels.top(16)
		st["timestamped_lines"] = tsLines
		if tsFirst != "" {
			st["first_timestamp"], st["last_timestamp"] = tsFirst, tsLast
		}
		st["top_templates"] = templates.top(topN)
		st["templates_truncated"] = templates.overflow
		st["distinct_templates"] = len(templates.m)
		if len(errorSamples) > 0 {
			st["error_samples"] = errorSamples
		}
	}
	a.p.Structure = st
	return nil
}

// ---- chunk read-back --------------------------------------------------------------

// ReadChunk returns chunk idx of the profiled file as text, at most maxBytes of
// it (truncated reports whether it was cut). JSON array chunks are wrapped in
// brackets and CSV chunks carry the header, so each chunk reads on its own.
func ReadChunk(r io.ReaderAt, p *Profile, idx, maxBytes int) (text string, truncated bool, err error) {
	if idx < 0 || idx >= len(p.Chunks) {
		return "", false, fmt.Errorf("chunk %d out of range (0..%d)", idx, len(p.Chunks)-1)
	}
	c := p.Chunks[idx]
	n := c.Length
	if maxBytes > 0 && n > int64(maxBytes) {
		n, truncated = int64(maxBytes), true
	}
	buf := make([]byte, n)
	got, err := r.ReadAt(buf, c.Offset)
	if err != nil && !(errors.Is(err, io.EOF) && got > 0) {
		return "", false, err
	}
	buf = buf[:got]
	if truncated {
		for len(buf) > 0 && !utf8.RuneStart(buf[len(buf)-1]) {
			buf = buf[:len(buf)-1]
		}
		if len(buf) > 0 && !utf8.Valid(buf[len(buf)-1:]) {
			buf = buf[:len(buf)-1]
		}
	}
	body := strings.ToValidUTF8(string(buf), "�")
	switch {
	case p.Format == JSON && p.JSONArray:
		// The range starts after the previous element (or the opening bracket)
		// and ends right after its last element: only separators to strip.
		body = strings.TrimLeft(body, " \t\r\n,")
		if truncated {
			return "[\n" + body, true, nil
		}
		return "[\n" + strings.TrimRight(body, " \t\r\n,") + "\n]", false, nil
	case p.Format == CSV && p.CSVHeader != "" && c.Offset > 0:
		return p.CSVHeader + "\n" + strings.TrimLeft(body, "\r\n"), truncated, nil
	}
	return body, truncated, nil
}
