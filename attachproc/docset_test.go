package attachproc

import (
	"archive/zip"
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type zipEntry struct {
	name   string
	body   string
	mode   fs.FileMode
	method uint16
}

func makeZip(t *testing.T, entries []zipEntry) *zip.Reader {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, e := range entries {
		h := &zip.FileHeader{Name: e.name, Method: e.method}
		if h.Method == 0 {
			h.Method = zip.Deflate
		}
		if e.mode != 0 {
			h.SetMode(e.mode)
		}
		fw, err := w.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	r, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func openTestRoot(t *testing.T) (*os.Root, string) {
	t.Helper()
	dir := t.TempDir()
	set := filepath.Join(dir, "set")
	if err := os.Mkdir(set, 0o755); err != nil {
		t.Fatal(err)
	}
	r, err := os.OpenRoot(set)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return r, dir
}

func TestExtractZipSafety(t *testing.T) {
	root, dir := openTestRoot(t)
	zr := makeZip(t, []zipEntry{
		{name: "docs/arch/overview.md", body: "# Overview\n"},
		{name: "docs/diagrams/flow.svg", body: "<svg xmlns='http://www.w3.org/2000/svg'/>"},
		{name: "../escape.md", body: "x"},
		{name: "docs/../../escape2.md", body: "x"},
		{name: "/abs.md", body: "x"},
		{name: "C:/win.md", body: "x"},
		{name: "docs\\back.md", body: "x"},
		{name: "docs/link.md", body: "/etc/passwd", mode: fs.ModeSymlink | 0o777},
		{name: "docs/inner.zip", body: "PK"},
		{name: "docs/run.sh", body: "#!/bin/sh"},
		{name: "__MACOSX/docs/._overview.md", body: "x"},
		{name: "docs/arch/overview.md", body: "# duplicate\n"},
		{name: "docs/Arch/OVERVIEW.md", body: "# case clash\n"},
		{name: "docs/arch/", body: ""},
	})
	rep, err := ExtractZip(zr, root, "", "docs.zip", DefaultZipLimits)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(rep.Extracted, ",") != "docs/arch/overview.md,docs/diagrams/flow.svg" {
		t.Fatalf("extracted = %v, skipped = %+v", rep.Extracted, rep.Skipped)
	}
	reasons := map[string]string{}
	for _, s := range rep.Skipped {
		reasons[s.Name] = s.Reason
	}
	for name, want := range map[string]string{
		"../escape.md": "path traversal", "docs/../../escape2.md": "path traversal", "/abs.md": "absolute", "C:/win.md": "drive letter",
		"docs\\back.md": "backslash", "docs/link.md": "symbolic link", "docs/inner.zip": "nested archive", "docs/run.sh": "not a documentation file",
		"__MACOSX/docs/._overview.md": "hidden or metadata", "docs/Arch/OVERVIEW.md": "letter case",
	} {
		if !strings.Contains(reasons[name], want) {
			t.Fatalf("%q skipped with %q, want %q", name, reasons[name], want)
		}
	}
	for _, p := range []string{"escape.md", "escape2.md", "abs.md", "set/escape.md"} {
		if _, err := os.Lstat(filepath.Join(dir, p)); err == nil {
			t.Fatalf("%s was written", p)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "set/docs/arch/overview.md")); string(b) != "# Overview\n" {
		t.Fatalf("first entry overwritten: %q", b)
	}
}

func TestExtractZipBombAndLimits(t *testing.T) {
	root, _ := openTestRoot(t)
	// Highly compressible entry: refused as a whole by the ratio limit.
	bomb := makeZip(t, []zipEntry{{name: "big.md", body: strings.Repeat("A", 4<<20)}})
	if _, err := ExtractZip(bomb, root, "", "bomb.zip", DefaultZipLimits); !errors.Is(err, ErrZipRefused) || !strings.Contains(err.Error(), "zip bomb") {
		t.Fatalf("bomb: %v", err)
	}
	// Total size limit counts real bytes.
	lim := DefaultZipLimits
	lim.MaxTotalBytes = 1000
	many := makeZip(t, []zipEntry{{name: "a.md", body: strings.Repeat("x", 600), method: zip.Store}, {name: "b.md", body: strings.Repeat("y", 600), method: zip.Store}})
	root2, _ := openTestRoot(t)
	if _, err := ExtractZip(many, root2, "", "many.zip", lim); !errors.Is(err, ErrZipRefused) {
		t.Fatalf("total limit: %v", err)
	}
	// Entry count limit.
	lim = DefaultZipLimits
	lim.MaxEntries = 1
	root3, _ := openTestRoot(t)
	if _, err := ExtractZip(many, root3, "", "many.zip", lim); !errors.Is(err, ErrZipRefused) {
		t.Fatalf("entries limit: %v", err)
	}
	// A header that understates the size: the real bytes are enforced.
	liar := makeZip(t, []zipEntry{{name: "liar.md", body: strings.Repeat("z", 5000), method: zip.Store}})
	liar.File[0].UncompressedSize64 = 10
	liar.File[0].CompressedSize64 = 10
	lim = DefaultZipLimits
	lim.MaxFileBytes = 100
	root4, _ := openTestRoot(t)
	if rep, err := ExtractZip(liar, root4, "", "liar.zip", lim); err == nil && len(rep.Extracted) > 0 {
		b, _ := root4.ReadFile("liar.md")
		if len(b) > 100 {
			t.Fatalf("lying header wrote %d bytes", len(b))
		}
	}
}

func TestBuildIndexLinksDuplicatesSensitivity(t *testing.T) {
	root, _ := openTestRoot(t)
	files := map[string]string{
		"arch/overview.md":    "# Overview\n\nSee [auth](../security/auth.md#token-lifetime), [bad anchor](../security/auth.md#nope), [missing](gone.md), [out](../../etc/passwd) and ![flow](../diagrams/flow.svg).\n\n## Local\n\n[self](#local)\n",
		"security/auth.md":    "# Auth\n\n## Token lifetime\n\nTokens live 15 minutes.\n\n## Secrets\n\nclient_secret = hunter2hunter2\n",
		"security/copy.md":    "# Auth\n\n## Token lifetime\n\nTokens live 15 minutes.\n\n## Secrets\n\nclient_secret = hunter2hunter2\n",
		"security/example.md": "# Example\n\npassword: <your-password>\n",
		"diagrams/flow.svg":   graphvizSVG,
	}
	for p, body := range files {
		if err := root.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := root.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	x, err := BuildIndex(RootSource{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if x.Stats.Markdown != 4 || x.Stats.SVG != 1 || x.Stats.DuplicateFiles != 1 {
		t.Fatalf("stats = %+v", x.Stats)
	}
	kinds := map[string]string{}
	for _, l := range x.Links {
		kinds[l.Target] = l.Kind + ">" + l.Resolved
	}
	for target, want := range map[string]string{
		"../security/auth.md#token-lifetime": "doc>security/auth.md",
		"../security/auth.md#nope":           "missing_anchor>security/auth.md",
		"gone.md":                            "missing>arch/gone.md",
		"../../etc/passwd":                   "outside>",
		"../diagrams/flow.svg":               "doc>diagrams/flow.svg",
		"#local":                             "anchor>arch/overview.md",
	} {
		if kinds[target] != want {
			t.Fatalf("link %q = %q, want %q", target, kinds[target], want)
		}
	}
	auth, cp, ex := x.FileByPath("security/auth.md"), x.FileByPath("security/copy.md"), x.FileByPath("security/example.md")
	if len(auth.Sensitive) == 0 || auth.Sensitive[0].Kind != "secret_assignment" || auth.Sensitive[0].Line != 9 {
		t.Fatalf("auth sensitivity = %+v", auth.Sensitive)
	}
	if len(ex.Sensitive) != 0 {
		t.Fatalf("a placeholder was flagged: %+v", ex.Sensitive)
	}
	if cp.DupOf != "security/auth.md" {
		t.Fatalf("copy dup_of = %q", cp.DupOf)
	}
	ref := auth.Sections[1].Ref
	if got := x.SourceRef(ref); got != "security/auth.md#L3-L6 (§ Auth > Token lifetime)" {
		t.Fatalf("source ref = %q", got)
	}
	if d := x.FileByPath("diagrams/flow.svg"); d.DiagramID != "D1" || x.SourceRef("D1") != "diagrams/flow.svg (diagram)" {
		t.Fatalf("diagram ref = %+v", d.DiagramID)
	}
	for _, h := range auth.Sensitive {
		if strings.Contains(h.Kind, "hunter2") {
			t.Fatal("a secret value was stored")
		}
	}
}

func TestSearchText(t *testing.T) {
	hits := SearchText(map[string]string{
		"S1": "The API gateway authenticates requests with OAuth2 tokens.",
		"S2": "Backups run nightly.",
		"S3": "Token refresh happens every 15 minutes; tokens are JWT.",
	}, "token authentication", 5)
	if len(hits) < 2 || hits[0].Ref != "S3" && hits[0].Ref != "S1" {
		t.Fatalf("hits = %+v", hits)
	}
	for _, h := range hits {
		if h.Ref == "S2" {
			t.Fatal("unrelated section matched")
		}
	}
}

func TestCleanArchivePath(t *testing.T) {
	for _, bad := range []string{"", "/x.md", "../x.md", "a/../../x.md", "a\\b.md", "C:x.md", "a/\x01.md", strings.Repeat("a/", 40) + "x.md"} {
		if _, err := CleanArchivePath(bad, DefaultZipLimits); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
	if p, err := CleanArchivePath("./a//b/./c.md", DefaultZipLimits); err != nil || p != "a/b/c.md" {
		t.Fatalf("clean = %q %v", p, err)
	}
}
