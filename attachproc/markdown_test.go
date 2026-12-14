package attachproc

import (
	"strings"
	"testing"
)

const mdSample = "\uFEFF---\ntitle: front matter\n---\n" + `Intro text before any heading.

# System Overview

The [gateway](gateway.md) forwards to [auth](../security/auth.md#token-lifetime "Auth").
See also [the spec][spec] and <https://example.com/x>.

## Components

| Name | Tech | Notes |
|------|:----:|-------|
| API  | Go   | [ref](api.md) |
| DB   | PG   | - |

- item one
- item two
  - nested
1. first

` + "```yaml\n# not a heading\npassword: inside code\n```\n" + `
Setext Title
============

Paragraph.

Second Level
------------

![diagram](diagrams/flow.svg)
<a href="raw.md">raw</a> and ` + "`[not](a-link.md)`" + `
[spec]: specs/api.md
[broken][nowhere]

## Components
duplicate heading
`

func TestParseMarkdownStructure(t *testing.T) {
	d, err := ParseMarkdown(strings.NewReader(mdSample))
	if err != nil {
		t.Fatal(err)
	}
	if !d.FrontMatter || d.Title != "System Overview" {
		t.Fatalf("front matter %v title %q", d.FrontMatter, d.Title)
	}
	var titles []string
	for _, s := range d.Sections {
		titles = append(titles, s.Title)
	}
	want := []string{"(preamble)", "System Overview", "Components", "Setext Title", "Second Level", "Components"}
	if strings.Join(titles, "|") != strings.Join(want, "|") {
		t.Fatalf("sections = %q", titles)
	}
	comp := d.Sections[2]
	if comp.Level != 2 || comp.PathString() != "System Overview > Components" || comp.Tables != 1 || comp.CodeBlocks != 1 || comp.Lists != 1 {
		t.Fatalf("components section = %+v", comp)
	}
	if d.Sections[3].Level != 1 || d.Sections[4].Level != 2 || d.Sections[4].PathString() != "Setext Title > Second Level" {
		t.Fatalf("setext: %+v %+v", d.Sections[3], d.Sections[4])
	}
	if d.Sections[5].Anchor != "components-1" || d.Sections[2].Anchor != "components" {
		t.Fatalf("duplicate anchors: %q %q", d.Sections[2].Anchor, d.Sections[5].Anchor)
	}
	// Line ranges cover the file without gaps and the heading line starts each section.
	lines := strings.Split(mdSample, "\n")
	for i, s := range d.Sections {
		if i > 0 && s.StartLine != d.Sections[i-1].EndLine+1 {
			t.Fatalf("gap before %q", s.Title)
		}
		if s.Level > 0 && !strings.Contains(lines[s.StartLine-1], s.Title) {
			t.Fatalf("section %q starts at line %d: %q", s.Title, s.StartLine, lines[s.StartLine-1])
		}
	}
	if len(d.Tables) != 1 || strings.Join(d.Tables[0].Columns, ",") != "Name,Tech,Notes" || d.Tables[0].Rows != 2 {
		t.Fatalf("tables = %+v", d.Tables)
	}
	if len(d.Code) != 1 || d.Code[0].Lang != "yaml" || d.Code[0].Lines != 2 {
		t.Fatalf("code = %+v", d.Code)
	}
	kinds := map[string]string{}
	for _, l := range d.Links {
		kinds[l.Target] = l.Kind
	}
	for target, kind := range map[string]string{
		"gateway.md": "relative", "../security/auth.md#token-lifetime": "relative", "https://example.com/x": "external",
		"api.md": "relative", "diagrams/flow.svg": "relative", "raw.md": "relative", "specs/api.md": "relative", "[nowhere]": "reference_missing",
	} {
		if kinds[target] != kind {
			t.Fatalf("link %q kind %q, want %q (all: %v)", target, kinds[target], kind, kinds)
		}
	}
	if _, ok := kinds["a-link.md"]; ok {
		t.Fatal("a link inside a code span was recorded")
	}
	for _, s := range d.Sections {
		if s.Title == "not a heading" {
			t.Fatal("a # line inside a code block became a heading")
		}
	}
	// A BOM keeps file offsets: section text read back by offset starts with the heading.
	s := d.Sections[1]
	if got := string(d.Text[s.Offset : s.Offset+s.Length]); !strings.HasPrefix(got, "# System Overview") {
		t.Fatalf("offset text = %q", got[:20])
	}
	if got := d.LineText(s.StartLine, s.StartLine); got != "# System Overview\n" {
		t.Fatalf("LineText = %q", got)
	}
}

func TestMarkdownPartsSplitAtBlocks(t *testing.T) {
	var b strings.Builder
	b.WriteString("# Big\n\n")
	for i := 0; i < 400; i++ {
		b.WriteString("Paragraph line with some words to fill the section up nicely.\n")
		if i%10 == 9 {
			b.WriteString("\n")
		}
	}
	b.WriteString("```\n" + strings.Repeat("code line inside a fence\n", 50) + "```\n")
	d, err := ParseMarkdown(strings.NewReader(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Parts) < 2 {
		t.Fatalf("parts = %d", len(d.Parts))
	}
	prev := 0
	for _, p := range d.Parts {
		if p.StartLine != prev+1 {
			t.Fatalf("parts not contiguous: %+v", d.Parts)
		}
		prev = p.EndLine
		if p.Length > MarkdownPartBytes*2 {
			t.Fatalf("part too long: %d", p.Length)
		}
	}
	if prev != d.Lines {
		t.Fatalf("parts end at %d of %d", prev, d.Lines)
	}
}

func TestMarkdownProfile(t *testing.T) {
	p, err := Analyze(strings.NewReader(mdSample), "overview.markdown", int64(len(mdSample)), 0)
	if err != nil {
		t.Fatal(err)
	}
	if p.Format != Markdown || p.RecordUnit != "section part" || p.Records != 6 || p.ChunkCount == 0 {
		t.Fatalf("profile = %+v", p)
	}
	v, _, err := Runs(strings.NewReader(mdSample), "overview.md", int64(len(mdSample)), 1<<20)
	if err != nil || len(v.Entries) != 6 || !strings.Contains(v.Entries[2].Text, "[§ System Overview > Components | lines") {
		t.Fatalf("runs view: %v %+v", err, v)
	}
}
