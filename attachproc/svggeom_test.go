package attachproc

import (
	"path/filepath"
	"strings"
	"testing"
)

// A hand-drawn diagram: boxes are rects named by their topmost text, arrows
// are lines/paths/polylines with markers, a sequence diagram hangs dashed
// lifelines from its boxes. Arrows are matched to boxes by position.
const geomSVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 900 400">
<defs><marker id="a"><path d="M0,0 L10,5 L0,10 z"/></marker></defs>
<rect x="10" y="10" width="200" height="60"/><text x="20" y="30">Billing</text><text x="20" y="50">orders and addresses</text>
<rect x="10" y="120" width="880" height="260"/><text x="400" y="370">Private network</text>
<rect x="20" y="140" width="200" height="80"/><text x="30" y="160">Gateway</text>
<rect x="600" y="140" width="200" height="80"/><text x="610" y="160">API</text>
<line x1="110" y1="140" x2="110" y2="72" marker-end="url(#a)"/><text x="120" y="110">HTTPS</text>
<path d="M220,180 L400,180 L400,190 L598,190" marker-end="url(#a)"/><text x="420" y="183">TLS :900</text>
<polyline points="700,222 700,300 120,300 120,222" marker-start="url(#a)" marker-end="url(#a)"/>
<line x1="500" y1="20" x2="560" y2="20" marker-end="url(#a)"/>
<g transform="translate(5,5)"><line x1="0" y1="0" x2="110" y2="140" marker-end="url(#a)"/></g>
</svg>`

func TestParseSVGGeometryRelations(t *testing.T) {
	d := parseSVGBytes([]byte(geomSVG))
	got := map[string]bool{}
	for _, r := range d.Inferred {
		got[r.From+" -> "+r.To+" ["+r.Label+"]"] = true
		if !strings.Contains(r.Source, "geometry") {
			t.Fatalf("source %q", r.Source)
		}
	}
	for _, want := range []string{"Gateway -> Billing [HTTPS]", "Gateway -> API [TLS :900]", "API -> Gateway [(both directions)]"} {
		if !got[want] {
			t.Fatalf("missing %q in %v", want, got)
		}
	}
	if len(d.Relations) != 0 {
		t.Fatalf("an inference became a declared relation: %+v", d.Relations)
	}
	// The free-floating arrow and the transformed one stay unresolved.
	if d.Connectors != 2 {
		t.Fatalf("unresolved connectors = %d, want 2", d.Connectors)
	}

	seq := `<svg xmlns="http://www.w3.org/2000/svg">
<rect x="100" y="10" width="100" height="40"/><text x="150" y="30">client</text>
<rect x="500" y="10" width="100" height="40"/><text x="550" y="30">server</text>
<line x1="150" y1="50" x2="150" y2="300" stroke-dasharray="5"/><line x1="550" y1="50" x2="550" y2="300" stroke-dasharray="5"/>
<text x="300" y="95">1. request</text><line x1="150" y1="100" x2="550" y2="100" marker-end="url(#a)"/>
<text x="300" y="145">2. response</text><line x1="550" y1="150" x2="150" y2="150" marker-end="url(#a)"/></svg>`
	d = parseSVGBytes([]byte(seq))
	if len(d.Inferred) != 2 || d.Inferred[0].From != "client" || d.Inferred[0].To != "server" || d.Inferred[0].Label != "1. request" ||
		d.Inferred[1].From != "server" || d.Inferred[1].Label != "2. response" {
		t.Fatalf("sequence diagram: %+v", d.Inferred)
	}

	// Declared relations win: no geometric guessing on top of them.
	d = parseSVGBytes([]byte(`<svg xmlns="http://www.w3.org/2000/svg"><g class="edge"><title>a-&gt;b</title></g>` +
		`<rect x="0" y="0" width="50" height="50"/><text x="5" y="20">A</text><rect x="100" y="0" width="50" height="50"/><text x="105" y="20">B</text>` +
		`<line x1="50" y1="25" x2="100" y2="25" marker-end="url(#m)"/></svg>`))
	if len(d.Relations) != 1 || len(d.Inferred) != 0 {
		t.Fatalf("declared %+v inferred %+v", d.Relations, d.Inferred)
	}
}

func TestPathPoints(t *testing.T) {
	pts := pathPoints("M10,10 l20,0 H50 v10 C60,20 70,30 80,40 Z")
	want := [][2]float64{{10, 10}, {30, 10}, {50, 10}, {50, 20}, {80, 40}, {10, 10}}
	if len(pts) != len(want) {
		t.Fatalf("%v", pts)
	}
	for i := range want {
		if pts[i] != want[i] {
			t.Fatalf("point %d = %v, want %v", i, pts[i], want[i])
		}
	}
	if pathPoints("L10 10") != nil {
		t.Fatal("a path without a moveto must give nothing")
	}
}

// The sanitized copy keeps plain presentation rules, so the rendering keeps
// the diagram's colors, and nothing that could load or run.
func TestSanitizeSVGKeepsSafeStyle(t *testing.T) {
	in := `<svg xmlns="http://www.w3.org/2000/svg"><style>svg{background:#152031}
text{fill:rgb(230,235,245);font-family:system-ui,"Segoe UI"}
rect.box{fill:rgba(69,196,132,.12);stroke:rgb(123,217,168);behavior:url(x.htc)}
.evil{fill:url(https://attacker.example/x)}
.bg{background-image:url(https://attacker.example/y)}
@import url(https://attacker.example/z.css);
.late{fill:red}</style><rect class="box" x="0" y="0" width="10" height="10"/><text class="evil">t</text></svg>`
	out, err := SanitizeSVG([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	o := string(out)
	for _, want := range []string{"<style>", "text{fill:rgb(230,235,245)", "rect.box{fill:rgba(69,196,132,.12);stroke:rgb(123,217,168)}"} {
		if !strings.Contains(o, want) {
			t.Fatalf("sanitized style lacks %q:\n%s", want, o)
		}
	}
	for _, bad := range []string{"attacker", "@import", "behavior", "background", ".late"} {
		if strings.Contains(o, bad) {
			t.Fatalf("sanitized style kept %q:\n%s", bad, o)
		}
	}
	if bg := SVGBackground([]byte(in)); bg != "#152031" {
		t.Fatalf("background = %q", bg)
	}
	if bg := SVGBackground([]byte(`<svg xmlns="http://www.w3.org/2000/svg"><style>svg{background:url(http://x/y)}</style></svg>`)); bg != "" {
		t.Fatalf("a url background was accepted: %q", bg)
	}
	if bg := SVGBackground([]byte(`<svg xmlns="http://www.w3.org/2000/svg"><style>svg{background:red;--x:1}</style></svg>`)); bg != "red" {
		t.Fatalf("named color: %q", bg)
	}
	// Markup inside a style element is dropped, not copied.
	out, err = SanitizeSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg"><style>a{fill:red}<script>x()</script></style></svg>`))
	if err != nil || strings.Contains(string(out), "script") || strings.Contains(string(out), "x()") {
		t.Fatalf("%v %s", err, out)
	}
}

func TestBuildIndexResolvesPublishedLinks(t *testing.T) {
	root, _ := openTestRoot(t)
	files := map[string]string{
		"pages/00-intro/start.md":  "# Start\n\nSee [security](security.html#obciazenie), [roles](security.html#role-kluczy), ![d](../assets/flow.svg) and [gone](nothing.html).\n",
		"pages/03-sec/security.md": "# Security\n\n## Obciążenie\n\ntext\n\n## Role kluczy\n\nkeys\n",
		"assets/flow.svg":          `<svg xmlns="http://www.w3.org/2000/svg"><text>x</text></svg>`,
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
	kinds := map[string]DocLink{}
	for _, l := range x.Links {
		kinds[l.Target] = l
	}
	if l := kinds["security.html#obciazenie"]; l.Kind != "doc" || l.Resolved != "pages/03-sec/security.md" || l.Via != "basename" {
		t.Fatalf("html link to another folder: %+v", l)
	}
	if l := kinds["security.html#role-kluczy"]; l.Kind != "doc" {
		t.Fatalf("anchor: %+v", l)
	}
	if l := kinds["../assets/flow.svg"]; l.Kind != "doc" || l.Resolved != "assets/flow.svg" {
		t.Fatalf("asset by name: %+v", l)
	}
	if l := kinds["nothing.html"]; l.Kind != "missing" {
		t.Fatalf("missing: %+v", l)
	}
	if x.Stats.DocLinks != 3 || x.Version != IndexVersion {
		t.Fatalf("stats %+v", x.Stats)
	}
}
