package attachproc

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"html"
	"net/url"
	"strings"
	"testing"
)

const graphvizSVG = `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="200" height="100" viewBox="0 0 200 100">
<title>Payment flow</title>
<g id="graph0" class="graph">
<g id="node1" class="node"><title>gateway</title><ellipse cx="10" cy="10" rx="5" ry="5"/><text x="10" y="10">API Gateway</text></g>
<g id="node2" class="node"><title>payments</title><text x="50" y="10">Payments <tspan>Service</tspan></text></g>
<g id="edge1" class="edge"><title>gateway&#45;&gt;payments</title><path d="M0,0L1,1"/><text>mTLS</text></g>
<line x1="0" y1="0" x2="5" y2="5" marker-end="url(#arrow)"/>
</g>
</svg>`

func TestParseSVGGraphviz(t *testing.T) {
	d, err := ParseSVG(strings.NewReader(graphvizSVG))
	if err != nil {
		t.Fatal(err)
	}
	if d.Title != "Payment flow" || d.ViewBox != "0 0 200 100" {
		t.Fatalf("title/viewbox: %q %q", d.Title, d.ViewBox)
	}
	if len(d.Nodes) != 2 || d.Nodes[0].Name != "gateway" || d.Nodes[0].Label != "API Gateway" || d.Nodes[1].Label != "Payments Service" {
		t.Fatalf("nodes = %+v", d.Nodes)
	}
	if len(d.Relations) != 1 || d.Relations[0].From != "API Gateway (gateway)" || d.Relations[0].To != "Payments Service (payments)" || d.Relations[0].Label != "mTLS" || d.Relations[0].Source != "graphviz edge" {
		t.Fatalf("relations = %+v", d.Relations)
	}
	if d.Connectors != 1 {
		t.Fatalf("connectors = %d", d.Connectors)
	}
}

func TestParseSVGHostileContentIsInert(t *testing.T) {
	hostile := `<?xml version="1.0"?>
<!DOCTYPE svg [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
  <!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;"><!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">
]>
<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" onload="alert(1)">
<script>fetch('http://attacker.example/x')</script>
<style>@import url(http://attacker.example/a.css);</style>
<image xlink:href="http://attacker.example/img.png"/>
<a href="javascript:alert(2)"><text>Click</text></a>
<foreignObject><div xmlns="http://www.w3.org/1999/xhtml">Label in HTML</div></foreignObject>
<text>&xxe;</text>
</svg>`
	d, err := ParseSVG(strings.NewReader(hostile))
	if err != nil {
		t.Fatal(err)
	}
	notes := strings.Join(d.Security, "\n")
	for _, want := range []string{"DOCTYPE", "ENTITY", "<script>", "event handler", "external references", "javascript:", "<foreignObject>", "<style>", "<image>"} {
		if !strings.Contains(notes, want) {
			t.Fatalf("missing note %q in %q", want, notes)
		}
	}
	// The custom entity is never expanded: strict parsing stops there.
	if !d.Partial || d.ParseError == "" {
		t.Fatalf("an undefined entity must stop parsing: %+v", d)
	}
	for _, l := range d.Labels {
		if strings.Contains(l.Text, "root:") || strings.Contains(l.Text, "aaaaaaaaaa") {
			t.Fatalf("entity expanded: %q", l.Text)
		}
	}
	var texts []string
	for _, l := range d.Labels {
		texts = append(texts, l.Text)
	}
	if !strings.Contains(strings.Join(texts, "|"), "Label in HTML") || !strings.Contains(strings.Join(texts, "|"), "Click") {
		t.Fatalf("labels = %q", texts)
	}

	clean, err := SanitizeSVG([]byte(strings.Replace(hostile, "<text>&xxe;</text>", "", 1)))
	if err != nil {
		t.Fatal(err)
	}
	low := strings.ToLower(string(clean))
	for _, bad := range []string{"<script", "onload", "attacker", "javascript", "@import", "<style", "<image", "foreignobject", "<!doctype", "entity", "<a "} {
		if strings.Contains(low, bad) {
			t.Fatalf("sanitized SVG still contains %q:\n%s", bad, clean)
		}
	}
	if !strings.Contains(string(clean), "Label in HTML") || !strings.Contains(string(clean), "Click") {
		t.Fatalf("sanitized SVG lost the labels:\n%s", clean)
	}
	if _, err := ParseSVG(bytes.NewReader(clean)); err != nil {
		t.Fatal(err)
	}
}

func TestParseSVGDeclaredRelations(t *testing.T) {
	mermaid := `<svg xmlns="http://www.w3.org/2000/svg">
<g class="nodes"><g class="node default" id="flowchart-Web-0"><text>Web App</text></g><g class="node default" id="flowchart-DB-1"><text>Orders DB</text></g></g>
<path id="L-Web-DB-0" class="flowchart-link" d="M0 0"/>
<g class="link" data-entity-1="User" data-entity-2="Web"><path d="M0 0"/></g>
<!--link Web to Queue-->
<line data-source="Web" data-target="Cache" data-label="read-through"/>
</svg>`
	d, err := ParseSVG(strings.NewReader(mermaid))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, r := range d.Relations {
		got[r.From+"->"+r.To] = r.Source
	}
	for k, src := range map[string]string{"Web App (Web)->Orders DB (DB)": "mermaid edge id", "User->Web App (Web)": "plantuml link", "Web App (Web)->Queue": "plantuml comment", "Web App (Web)->Cache": "data attributes"} {
		if got[k] != src {
			t.Fatalf("relation %q source %q (all %v)", k, got[k], got)
		}
	}
}

func TestParseSVGDrawioModel(t *testing.T) {
	model := `<mxGraphModel><root><mxCell id="0"/><mxCell id="a" value="&lt;b&gt;Frontend&lt;/b&gt;" vertex="1"/><mxCell id="b" value="Backend API" vertex="1"/><mxCell id="e" value="HTTPS" edge="1" source="a" target="b"/></root></mxGraphModel>`
	var buf bytes.Buffer
	w, _ := flate.NewWriter(&buf, flate.BestCompression)
	_, _ = w.Write([]byte(url.QueryEscape(model)))
	_ = w.Close()
	compressed := base64.StdEncoding.EncodeToString(buf.Bytes())
	content := `<mxfile><diagram id="d">` + compressed + `</diagram></mxfile>`
	svg := `<svg xmlns="http://www.w3.org/2000/svg" content="` + html.EscapeString(content) + `"><g><text>Frontend</text></g></svg>`
	d, err := ParseSVG(strings.NewReader(svg))
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Relations) != 1 || d.Relations[0].From != "Frontend" || d.Relations[0].To != "Backend API" || d.Relations[0].Label != "HTTPS" || d.Relations[0].Source != "draw.io model" {
		t.Fatalf("draw.io relations = %+v", d.Relations)
	}
}

func TestSVGProfile(t *testing.T) {
	p, err := Analyze(strings.NewReader(graphvizSVG), "flow.svg", int64(len(graphvizSVG)), 0)
	if err != nil {
		t.Fatal(err)
	}
	if p.Format != SVG || p.Records == 0 || p.ChunkCount != 1 {
		t.Fatalf("profile = %+v", p)
	}
}
