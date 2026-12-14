package attachproc

import (
	"fmt"
	"strings"
	"testing"
)

func TestUniqueViewCountsAndOrder(t *testing.T) {
	// 15 840 records, 197 distinct (like the production 5MB.json sample).
	var b strings.Builder
	b.WriteString("[")
	for i := range 15840 {
		if i > 0 {
			b.WriteString(",")
		}
		k := i % 197
		fmt.Fprintf(&b, `{"id":%d,"v":"value-%d"}`, k, k)
	}
	b.WriteString("]")
	body := b.String()
	v, p, err := Unique(strings.NewReader(body), "5MB.json", int64(len(body)), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if !v.Complete || len(v.Entries) != 197 || v.Records != 15840 || p.Dedup.Duplicates != 15643 {
		t.Fatalf("complete=%v entries=%d records=%d dups=%d", v.Complete, len(v.Entries), v.Records, p.Dedup.Duplicates)
	}
	var total int64
	for i, e := range v.Entries {
		total += e.Count
		if e.First != int64(i) || !strings.Contains(e.Text, fmt.Sprintf(`"id":%d,`, i)) {
			t.Fatalf("entry %d: first=%d %q", i, e.First, e.Text)
		}
	}
	if total != 15840 || v.Entries[0].Count != 81 || v.Entries[196].Count != 80 || v.Covered(0, 197) != 15840 {
		t.Fatalf("counts total=%d first=%d last=%d", total, v.Entries[0].Count, v.Entries[196].Count)
	}
	if v.Entries[0].Last != 15760 {
		t.Fatalf("last occurrence %d", v.Entries[0].Last)
	}
}

func TestUniqueViewBudget(t *testing.T) {
	var b strings.Builder
	for i := range 1000 {
		fmt.Fprintf(&b, "{\"id\":%d}\n", i)
	}
	v, _, err := Unique(strings.NewReader(b.String()), "x.jsonl", int64(b.Len()), 500)
	if err != nil || v.Complete || v.Bytes > 500 {
		t.Fatalf("budget: complete=%v bytes=%d err=%v", v.Complete, v.Bytes, err)
	}
}

func TestRunsKeepOrder(t *testing.T) {
	body := "a start\nb retry\nb retry\nb retry\nc done\nb retry\n"
	v, _, err := Runs(strings.NewReader(body), "app.log", int64(len(body)), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, e := range v.Entries {
		got = append(got, fmt.Sprintf("%s×%d@%d-%d", e.Text, e.Count, e.First, e.Last))
	}
	if strings.Join(got, "|") != "a start×1@0-0|b retry×3@1-3|c done×1@4-4|b retry×1@5-5" {
		t.Fatalf("runs = %v", got)
	}
}

func TestViewDocumentAndClip(t *testing.T) {
	body := `{"a":{"b":1}}`
	v, _, _ := Unique(strings.NewReader(body), "d.json", int64(len(body)), 1<<20)
	if v.Complete || len(v.Entries) != 0 {
		t.Fatalf("document view: %+v", v)
	}
	long := strings.Repeat("ż", MaxViewRecordBytes) + "\n"
	v, _, _ = Runs(strings.NewReader(long), "l.txt", int64(len(long)), 1<<20)
	if v.Clipped != 1 || len(v.Entries[0].Text) > MaxViewRecordBytes || strings.ContainsRune(v.Entries[0].Text, '�') {
		t.Fatalf("clip: %d %d", v.Clipped, len(v.Entries[0].Text))
	}
	csvBody := "h1,h2\n1,2\n1,2\n3,4\n"
	v, _, _ = Unique(strings.NewReader(csvBody), "t.csv", int64(len(csvBody)), 1<<20)
	if v.Header != "h1,h2" || len(v.Entries) != 2 || v.Entries[0].Count != 2 {
		t.Fatalf("csv view: %+v", v)
	}
}
