package attachproc

import (
	"io"
	"unicode/utf8"
)

// Views turn a file into what a model reads, without touching the file:
//
//   - Unique: every distinct record once (after the same normalization as the
//     duplicate statistics: JSON key order and whitespace, surrounding blanks),
//     in first-occurrence order, with how many times it occurs and where. For
//     record sets (JSON, JSONL, CSV, XML) where order carries no meaning.
//   - Runs: the records in their original order, consecutive identical
//     records collapsed into one entry with a repeat count. For logs and text,
//     where order and timing matter.
//
// Both keep counts so nothing a model reads loses how often it occurred.

// MaxViewRecordBytes clips one record in a view; the clip is counted.
const MaxViewRecordBytes = 16 << 10

// ViewEntry is one record of a view.
type ViewEntry struct {
	Text    string // the record (clipped to MaxViewRecordBytes)
	Count   int64  // occurrences (Unique) or consecutive repeats (Runs)
	First   int64  // index of its first occurrence (0-based record index)
	Last    int64  // index of its last occurrence
	Clipped bool
}

// View is an ordered list of entries covering the whole file, or the start
// of it when Complete is false (the memory budget ran out).
type View struct {
	Kind     string // "unique" or "runs"
	Entries  []ViewEntry
	Records  int64 // records in the file
	Bytes    int64 // text bytes of the entries
	Complete bool
	Clipped  int64
	Header   string // CSV header line, shown once before the entries
}

// Unique builds the distinct-record view of a file; maxBytes bounds the
// text kept in memory.
func Unique(r io.Reader, name string, size int64, maxBytes int64) (*View, *Profile, error) {
	v := &View{Kind: "unique", Complete: true}
	idx := map[uint64]int{}
	var n int64
	p, err := analyzeWith(r, name, size, 0, func(h uint64, text func() string) {
		rec := n
		n++
		if i, ok := idx[h]; ok {
			v.Entries[i].Count++
			v.Entries[i].Last = rec
			return
		}
		if !v.Complete {
			return
		}
		e := newEntry(text(), rec)
		if v.Bytes+int64(len(e.Text)) > maxBytes {
			v.Complete = false
			return
		}
		v.add(e)
		idx[h] = len(v.Entries) - 1
	})
	if err != nil {
		return nil, nil, err
	}
	v.finish(p, n)
	return v, p, nil
}

// Runs builds the original-order view with consecutive repeats collapsed.
func Runs(r io.Reader, name string, size int64, maxBytes int64) (*View, *Profile, error) {
	v := &View{Kind: "runs", Complete: true}
	var last uint64
	var n int64
	p, err := analyzeWith(r, name, size, 0, func(h uint64, text func() string) {
		rec := n
		n++
		if !v.Complete {
			return
		}
		if len(v.Entries) > 0 && h == last {
			e := &v.Entries[len(v.Entries)-1]
			e.Count++
			e.Last = rec
			return
		}
		e := newEntry(text(), rec)
		if v.Bytes+int64(len(e.Text)) > maxBytes {
			v.Complete = false
			return
		}
		v.add(e)
		last = h
	})
	if err != nil {
		return nil, nil, err
	}
	v.finish(p, n)
	return v, p, nil
}

func newEntry(text string, rec int64) ViewEntry {
	e := ViewEntry{Text: text, Count: 1, First: rec, Last: rec}
	if len(e.Text) > MaxViewRecordBytes {
		cut := MaxViewRecordBytes
		for cut > 0 && !utf8.RuneStart(e.Text[cut]) {
			cut--
		}
		e.Text, e.Clipped = e.Text[:cut], true
	}
	return e
}

func (v *View) add(e ViewEntry) {
	if e.Clipped {
		v.Clipped++
	}
	v.Entries = append(v.Entries, e)
	v.Bytes += int64(len(e.Text))
}

func (v *View) finish(p *Profile, n int64) {
	v.Records = n
	v.Header = p.CSVHeader
	// A JSON document that is not a record list has no record text to show:
	// the view would be empty, so the caller reads the file instead.
	if p.Format == JSON && !p.JSONArray {
		v.Complete = false
		v.Entries = nil
	}
}

// Covered returns how many file records the entries [from, to) represent.
func (v *View) Covered(from, to int) int64 {
	var c int64
	for _, e := range v.Entries[from:to] {
		c += e.Count
	}
	return c
}
