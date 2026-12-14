// Package attachproc profiles a chat attachment programmatically: format
// detection, streaming parsing, statistics, structure, exact-duplicate
// detection and record-aligned chunking. It only reads bytes. Nothing in a file
// is executed, evaluated or followed (no XML external entities, no includes, no
// links), and memory stays bounded whatever the file size: one record at a time
// plus capped statistics tables.
//
// The profile replaces "send the whole file to the model": callers show the
// profile to the agent and hand a model only selected chunks.
package attachproc

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"hash/fnv"
	"io"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"
)

// Format is a supported attachment format.
type Format string

const (
	JSON  Format = "json"
	JSONL Format = "jsonl"
	CSV   Format = "csv"
	TXT   Format = "txt"
	XML   Format = "xml"
	LOG   Format = "log"
	// Markdown and SVG documentation (markdown.go, svg.go).
	Markdown Format = "markdown"
	SVG      Format = "svg"
)

// Limits. They bound memory and the size of the profile shown to a model.
const (
	DefaultChunkBytes = 24 << 10
	MinChunkBytes     = 4 << 10
	MaxChunkBytes     = 128 << 10
	// MaxRecordBytes bounds one record (a JSON array element, a CSV row, an
	// XML child, a line kept for statistics). A larger record stops parsing
	// with a partial profile instead of loading it into memory.
	MaxRecordBytes = 16 << 20
	maxLineKeep    = 1 << 20
	maxDedupKeys   = 500_000
	maxPaths       = 256
	maxColumns     = 256
	maxDistinct    = 1000
	maxTemplates   = 20_000
	maxErrors      = 5
	maxPreview     = 160
	maxExample     = 80
	topN           = 10
	sniffBytes     = 8 << 10
)

// ErrUnsupported is returned for a file whose format is not supported.
var ErrUnsupported = errors.New("unsupported attachment format")

// FormatForName maps a file extension to a format.
func FormatForName(name string) (Format, error) {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".json":
		return JSON, nil
	case ".jsonl", ".ndjson":
		return JSONL, nil
	case ".csv", ".tsv":
		return CSV, nil
	case ".txt", ".text":
		return TXT, nil
	case ".md", ".markdown":
		return Markdown, nil
	case ".svg":
		return SVG, nil
	case ".xml":
		return XML, nil
	case ".log":
		return LOG, nil
	}
	return "", fmt.Errorf("%w: %q (supported: .json .jsonl .ndjson .csv .tsv .txt .md .markdown .svg .xml .log)", ErrUnsupported, filepath.Ext(name))
}

// Chunk is a record-aligned byte range of the file.
type Chunk struct {
	Index       int   `json:"index"`
	Offset      int64 `json:"offset"`
	Length      int64 `json:"length"`
	FirstRecord int64 `json:"first_record"`
	Records     int64 `json:"records"`
}

// DupGroup is one set of identical records.
type DupGroup struct {
	Count       int64  `json:"count"`
	FirstRecord int64  `json:"first_record"`
	Preview     string `json:"preview"`
}

// Dedup summarizes exact duplicates after normalization (JSON key order and
// whitespace, CSV/line surrounding whitespace).
type Dedup struct {
	Unique     int64      `json:"unique"`
	Duplicates int64      `json:"duplicates"`
	Complete   bool       `json:"complete"` // false: more distinct records than tracked; counts are lower bounds
	Top        []DupGroup `json:"top,omitempty"`
}

// Profile is the programmatic analysis of one file.
type Profile struct {
	Name        string   `json:"name"`
	Format      Format   `json:"format"`
	Size        int64    `json:"size_bytes"`
	SHA256      string   `json:"sha256"`
	Lines       int64    `json:"lines"`
	Records     int64    `json:"records"`
	RecordUnit  string   `json:"record_unit"`
	InvalidUTF8 int64    `json:"invalid_utf8_records,omitempty"`
	ParseErrors int64    `json:"parse_errors"`
	Errors      []string `json:"first_errors,omitempty"`
	Partial     bool     `json:"partial,omitempty"` // parsing stopped early; statistics cover the part read
	Structure   any      `json:"structure"`
	Dedup       Dedup    `json:"dedup"`
	ChunkBytes  int      `json:"chunk_bytes"`
	Chunks      []Chunk  `json:"-"`
	ChunkCount  int      `json:"chunk_count"`
	// CSVHeader is the raw header line, prepended to every CSV chunk.
	CSVHeader string `json:"-"`
	// JSONArray marks a top-level JSON array: chunks are element runs.
	JSONArray bool `json:"-"`
}

// Analyze reads r (size bytes, from a file named name) and returns its profile.
// chunkBytes <= 0 uses DefaultChunkBytes.
func Analyze(r io.Reader, name string, size int64, chunkBytes int) (*Profile, error) {
	return analyzeWith(r, name, size, chunkBytes, nil)
}

func analyzeWith(r io.Reader, name string, size int64, chunkBytes int, collect func(uint64, func() string)) (*Profile, error) {
	f, err := FormatForName(name)
	if err != nil {
		return nil, err
	}
	switch {
	case chunkBytes <= 0:
		chunkBytes = DefaultChunkBytes
	case chunkBytes < MinChunkBytes:
		chunkBytes = MinChunkBytes
	case chunkBytes > MaxChunkBytes:
		chunkBytes = MaxChunkBytes
	}
	p := &Profile{Name: name, Format: f, Size: size, ChunkBytes: chunkBytes}
	sum := sha256.New()
	cr := &countReader{r: io.TeeReader(r, sum)}
	br := bufio.NewReaderSize(cr, 64<<10)
	head, _ := br.Peek(sniffBytes)
	if err := sniff(head); err != nil {
		return nil, err
	}
	a := &analyzer{p: p, br: br, cr: cr, dd: newDeduper()}
	a.dd.collect = collect
	switch f {
	case JSON:
		err = a.json()
	case JSONL:
		err = a.jsonl()
	case CSV:
		err = a.csv()
	case XML:
		err = a.xml()
	case Markdown:
		err = a.markdown()
	case SVG:
		err = a.svg()
	default:
		err = a.text(f == LOG)
	}
	if err != nil {
		return nil, err
	}
	// Hash the remainder so the digest always covers the whole file.
	_, _ = io.Copy(io.Discard, br)
	p.Lines = cr.newlines
	if cr.n > 0 && cr.last != '\n' {
		p.Lines++
	}
	if p.Records == 0 && len(p.Chunks) == 0 && cr.n > 0 {
		// Nothing record-shaped: one chunk covers the file (read back clipped).
		p.Chunks = []Chunk{{Index: 0, Offset: 0, Length: cr.n}}
	}
	p.SHA256 = hex.EncodeToString(sum.Sum(nil))
	p.Dedup = a.dd.result()
	p.ChunkCount = len(p.Chunks)
	return p, nil
}

// sniff rejects binary and UTF-16/32 content: only UTF-8 text is parsed.
func sniff(head []byte) error {
	switch {
	case bytes.HasPrefix(head, []byte{0xFF, 0xFE}), bytes.HasPrefix(head, []byte{0xFE, 0xFF}):
		return fmt.Errorf("%w: UTF-16/UTF-32 text; convert the file to UTF-8", ErrUnsupported)
	case bytes.IndexByte(head, 0) >= 0:
		return fmt.Errorf("%w: binary content (NUL bytes)", ErrUnsupported)
	}
	return nil
}

// countReader counts bytes read and enforces the per-record limit between
// marks, so a malformed file (an unterminated CSV quote, a giant JSON element)
// cannot pull the whole file into memory.
type countReader struct {
	r        io.Reader
	n        int64
	mark     int64
	limit    bool
	newlines int64
	last     byte
}

var errRecordTooLarge = fmt.Errorf("a single record exceeds %d MiB", MaxRecordBytes>>20)

func (c *countReader) Read(b []byte) (int, error) {
	if c.limit && c.n-c.mark > MaxRecordBytes+(128<<10) {
		return 0, errRecordTooLarge
	}
	n, err := c.r.Read(b)
	c.n += int64(n)
	if n > 0 {
		c.newlines += int64(bytes.Count(b[:n], []byte{'\n'}))
		c.last = b[n-1]
	}
	return n, err
}

// analyzer carries the shared state of one pass.
type analyzer struct {
	p  *Profile
	br *bufio.Reader
	cr *countReader
	dd *deduper
	// chunk under construction
	chunkOpen bool
	chunk     Chunk
}

func (a *analyzer) addError(format string, args ...any) {
	a.p.ParseErrors++
	if len(a.p.Errors) < maxErrors {
		a.p.Errors = append(a.p.Errors, clip(fmt.Sprintf(format, args...), 200))
	}
}

// record registers one record spanning [start,end) for chunking.
func (a *analyzer) record(start, end int64) {
	idx := a.p.Records
	a.p.Records++
	if a.chunkOpen && end-a.chunk.Offset > int64(a.p.ChunkBytes) && a.chunk.Records > 0 {
		a.closeChunk()
	}
	if !a.chunkOpen {
		a.chunk = Chunk{Index: len(a.p.Chunks), Offset: start, FirstRecord: idx}
		a.chunkOpen = true
	}
	a.chunk.Records++
	a.chunk.Length = end - a.chunk.Offset
}

func (a *analyzer) closeChunk() {
	if a.chunkOpen {
		a.p.Chunks = append(a.p.Chunks, a.chunk)
		a.chunkOpen = false
	}
}

// lineReader yields lines with their byte offsets. A line longer than
// maxLineKeep is returned truncated (the rest is skipped but counted).
type lineReader struct {
	br  *bufio.Reader
	off int64
}

func (l *lineReader) next() (line []byte, start, end int64, err error) {
	start = l.off
	var buf []byte
	for {
		frag, e := l.br.ReadSlice('\n')
		l.off += int64(len(frag))
		if len(buf) < maxLineKeep {
			room := maxLineKeep - len(buf)
			if len(frag) > room {
				buf = append(buf, frag[:room]...)
			} else {
				buf = append(buf, frag...)
			}
		}
		if e == bufio.ErrBufferFull {
			continue
		}
		if e != nil && len(buf) == 0 && l.off == start {
			return nil, start, l.off, e
		}
		return bytes.TrimRight(buf, "\r\n"), start, l.off, nil
	}
}

func clip(s string, n int) string {
	s = strings.ToValidUTF8(s, "�")
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

// ---- dedup ------------------------------------------------------------------

type dupInfo struct {
	count int64
	first int64
}

type deduper struct {
	// collect, when set, sees every record's normalized hash in file order
	// with its text (views.go builds the unique and run views from it).
	collect  func(h uint64, text func() string)
	seen     map[uint64]*dupInfo
	preview  map[uint64]string
	full     bool
	unique   int64
	dups     int64
	hasher   hash.Hash64
	recIndex int64
}

func newDeduper() *deduper {
	return &deduper{seen: map[uint64]*dupInfo{}, preview: map[uint64]string{}, hasher: fnv.New64a()}
}

// add records one normalized record; preview is shown for duplicate groups.
func (d *deduper) add(key []byte, preview func() string) {
	idx := d.recIndex
	d.recIndex++
	d.hasher.Reset()
	_, _ = d.hasher.Write(key)
	h := d.hasher.Sum64()
	if d.collect != nil {
		d.collect(h, preview)
	}
	if e, ok := d.seen[h]; ok {
		e.count++
		d.dups++
		if e.count == 2 && len(d.preview) < maxDedupKeys/10 {
			d.preview[h] = clip(preview(), maxPreview)
		}
		return
	}
	if len(d.seen) >= maxDedupKeys {
		d.full = true
		d.unique++ // counted, but its duplicates can no longer be detected
		return
	}
	d.seen[h] = &dupInfo{count: 1, first: idx}
	d.unique++
}

func (d *deduper) result() Dedup {
	out := Dedup{Unique: d.unique, Duplicates: d.dups, Complete: !d.full}
	for h, e := range d.seen {
		if e.count > 1 {
			out.Top = append(out.Top, DupGroup{Count: e.count, FirstRecord: e.first, Preview: d.preview[h]})
		}
	}
	sort.Slice(out.Top, func(i, j int) bool {
		if out.Top[i].Count != out.Top[j].Count {
			return out.Top[i].Count > out.Top[j].Count
		}
		return out.Top[i].FirstRecord < out.Top[j].FirstRecord
	})
	if len(out.Top) > topN {
		out.Top = out.Top[:topN]
	}
	return out
}

// ---- counting helpers -------------------------------------------------------

// counter keeps up to capacity distinct keys with their counts.
type counter struct {
	m        map[string]int64
	capacity int
	overflow bool
}

func newCounter(capacity int) *counter { return &counter{m: map[string]int64{}, capacity: capacity} }

func (c *counter) add(k string) {
	if _, ok := c.m[k]; ok {
		c.m[k]++
		return
	}
	if len(c.m) >= c.capacity {
		c.overflow = true
		return
	}
	c.m[k] = 1
}

// KV is a value with its count.
type KV struct {
	Value string `json:"value"`
	Count int64  `json:"count"`
}

func (c *counter) top(n int) []KV {
	out := make([]KV, 0, len(c.m))
	for k, v := range c.m {
		out = append(out, KV{Value: k, Count: v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Value < out[j].Value
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}
