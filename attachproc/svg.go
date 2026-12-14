package attachproc

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// SVG parsing. An SVG is read as XML by encoding/xml in strict mode with no
// entity map and no charset reader: only the five predefined entities are
// expanded, a DTD is never read, nothing is fetched, nothing is executed.
// Scripts, event handlers, foreignObject and external references are reported
// as security notes and never acted on.
//
// What comes out is what the file states: text labels, the elements, and the
// relations the file declares explicitly (Graphviz edge titles, Mermaid edge
// ids, PlantUML link attributes and comments, draw.io model edges, generic
// data-source / data-target attributes). Arrows drawn without a declared
// endpoint are counted as unresolved connectors, not guessed.

// MaxSVGBytes is the largest SVG parsed.
const MaxSVGBytes = 16 << 20

const (
	maxSVGLabels    = 4000
	maxSVGNodes     = 4000
	maxSVGRelations = 4000
	maxSVGDepth     = 256
	maxDrawioBytes  = 8 << 20
)

// SVGLabel is one piece of text drawn in the diagram.
type SVGLabel struct {
	Text  string `json:"text"`
	Line  int    `json:"line"`
	Group string `json:"group,omitempty"` // id or title of the enclosing node/group
}

// SVGNode is an element the file marks as a diagram node.
type SVGNode struct {
	ID    string `json:"id"`
	Name  string `json:"name,omitempty"`
	Label string `json:"label,omitempty"`
	Kind  string `json:"kind"` // graphviz | mermaid | plantuml | drawio | attribute
	Line  int    `json:"line"`
}

// SVGRelation is a relation the file declares explicitly.
type SVGRelation struct {
	From   string `json:"from"`
	To     string `json:"to"`
	Label  string `json:"label,omitempty"`
	Source string `json:"source"` // how it was declared
	Line   int    `json:"line"`
}

// SVGDoc is the extracted content of an SVG file.
type SVGDoc struct {
	Title     string         `json:"title,omitempty"`
	Desc      string         `json:"desc,omitempty"`
	Width     string         `json:"width,omitempty"`
	Height    string         `json:"height,omitempty"`
	ViewBox   string         `json:"view_box,omitempty"`
	Generator string         `json:"generator,omitempty"`
	Elements  map[string]int `json:"elements"`
	Labels    []SVGLabel     `json:"labels"`
	Nodes     []SVGNode      `json:"nodes,omitempty"`
	Relations []SVGRelation  `json:"relations,omitempty"`
	// Inferred are arrows matched to boxes by their drawn position (see
	// svggeom.go): an inference from geometry, never a declared relation.
	Inferred   []SVGRelation `json:"inferred_relations,omitempty"`
	Connectors int           `json:"unresolved_connectors"` // arrows/lines with markers matched to no endpoint
	Links      []string      `json:"links,omitempty"`       // href values, recorded only
	Security   []string      `json:"security_notes,omitempty"`
	ParseError string        `json:"parse_error,omitempty"`
	Partial    bool          `json:"partial,omitempty"`
}

var (
	plantLinkRE   = regexp.MustCompile(`(?i)\blink\s+(\S+)\s+to\s+(\S+)`)
	gvEdgeRE      = regexp.MustCompile(`^(.+?)\s*(->|--)\s*(.+)$`)
	mermaidEdgeRE = regexp.MustCompile(`^L[-_](.+?)[-_](.+?)[-_]\d+$`)
	mermaidNodeRE = regexp.MustCompile(`^(?:flowchart|graph|state|classId)-(.+?)-\d+$`)
	cssURLRE      = regexp.MustCompile(`(?i)url\(\s*['"]?\s*([^'")\s]+)`)
)

type svgFrame struct {
	name    string
	id      string
	class   string
	group   string // label grouping key for text inside
	node    int    // index into Nodes, -1 when none
	edge    int    // index into Relations, -1
	textBuf *strings.Builder
	line    int
	tx      bool              // this element or an ancestor is transformed: coordinates are not absolute
	gattrs  map[string]string // position attributes of an untransformed <text>
}

// ParseSVG reads at most MaxSVGBytes of r.
func ParseSVG(r io.Reader) (*SVGDoc, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxSVGBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxSVGBytes {
		return nil, fmt.Errorf("%w: SVG larger than %d MiB", ErrUnsupported, MaxSVGBytes>>20)
	}
	if err := sniff(data[:min(len(data), sniffBytes)]); err != nil {
		return nil, err
	}
	return parseSVGBytes(data), nil
}

func newSVGDecoder(data []byte) *xml.Decoder {
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = true
	// No Entity map, no CharsetReader: predefined entities only, UTF-8 only.
	return dec
}

func parseSVGBytes(data []byte) *SVGDoc {
	d := &SVGDoc{Elements: map[string]int{}}
	notes := map[string]bool{}
	note := func(s string) {
		if !notes[s] {
			notes[s] = true
			d.Security = append(d.Security, s)
		}
	}
	dec := newSVGDecoder(data)
	var stack []*svgFrame
	nodeByID := map[string]int{}
	geom := &svgGeom{}
	rootSeen := false
	var drawio string
	for {
		line, _ := dec.InputPos()
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			d.ParseError = clip(err.Error(), 200)
			d.Partial = true
			break
		}
		switch t := tok.(type) {
		case xml.Directive:
			up := bytes.ToUpper(t)
			if bytes.Contains(up, []byte("DOCTYPE")) {
				note("DOCTYPE declaration ignored (no DTD or external entity is ever loaded)")
			}
			if bytes.Contains(up, []byte("ENTITY")) {
				note("ENTITY declarations ignored (custom entities are never expanded)")
			}
		case xml.ProcInst:
			if t.Target == "xml-stylesheet" {
				note("xml-stylesheet instruction ignored (never fetched)")
			}
		case xml.Comment:
			c := string(t)
			if m := plantLinkRE.FindStringSubmatch(c); m != nil && len(d.Relations) < maxSVGRelations {
				d.Relations = append(d.Relations, SVGRelation{From: clip(m[1], maxExample), To: clip(m[2], maxExample), Source: "plantuml comment", Line: line})
			}
			if strings.Contains(strings.ToLower(c), "generated by") && d.Generator == "" {
				d.Generator = clip(c, maxExample)
			}
		case xml.StartElement:
			if len(stack) >= maxSVGDepth {
				d.Partial = true
				d.ParseError = "element nesting too deep"
				break
			}
			name := strings.ToLower(t.Name.Local)
			d.Elements[name]++
			attrs := map[string]string{}
			for _, a := range t.Attr {
				k := strings.ToLower(a.Name.Local)
				if a.Name.Space != "" && !strings.Contains(a.Name.Space, "w3.org") {
					k = strings.ToLower(lastSeg(a.Name.Space)) + ":" + k
				}
				attrs[k] = a.Value
				if strings.HasPrefix(k, "on") {
					note("event handler attributes (on*) present; never executed")
				}
				if k == "href" || strings.HasSuffix(k, ":href") {
					v := strings.TrimSpace(a.Value)
					if !strings.HasPrefix(v, "#") {
						if len(d.Links) < 200 {
							d.Links = append(d.Links, clip(v, 300))
						}
						low := strings.ToLower(v)
						switch {
						case strings.HasPrefix(low, "javascript:"):
							note("javascript: URL present; never executed")
						case strings.HasPrefix(low, "data:"):
							note("embedded data: URI resources present; not decoded")
						default:
							note("external references (href) present; never fetched")
						}
					}
				}
				if k == "style" {
					for _, m := range cssURLRE.FindAllStringSubmatch(a.Value, -1) {
						if !strings.HasPrefix(m[1], "#") {
							note("CSS url() references to external resources present; never fetched")
						}
					}
				}
			}
			switch name {
			case "script":
				note("<script> elements present; never executed")
			case "foreignobject":
				note("<foreignObject> (embedded HTML) present; only its text is read")
			case "iframe", "embed", "object":
				note("<" + name + "> elements present; ignored")
			case "include":
				note("XInclude present; never resolved")
			case "image":
				note("<image> elements present; referenced images are not loaded")
			case "style":
				note("<style> elements present; not applied, @import never fetched")
			}
			if name == "svg" && !rootSeen {
				rootSeen = true
				d.Width, d.Height, d.ViewBox = clip(attrs["width"], 40), clip(attrs["height"], 40), clip(attrs["viewbox"], 80)
				if c := attrs["content"]; c != "" && strings.Contains(c, "mxfile") {
					drawio = c
				}
			}
			f := &svgFrame{name: name, id: attrs["id"], class: attrs["class"], node: -1, edge: -1, line: line}
			if len(stack) > 0 {
				f.group = stack[len(stack)-1].group
				f.tx = stack[len(stack)-1].tx
			}
			if attrs["transform"] != "" || name == "symbol" || name == "marker" || name == "pattern" || name == "defs" || name == "svg" && len(stack) > 0 {
				f.tx = true // shapes here are not drawn at their own coordinates
			}
			classes := " " + strings.ToLower(f.class) + " "
			// Graphviz: <g class="node"><title>A</title>, <g class="edge"><title>A->B</title>.
			// Mermaid: <g class="node ..." id="flowchart-A-0">, <path id="L-A-B-0">.
			// PlantUML: <g class="entity" data-entity="A">, <g class="link" data-entity-1 data-entity-2>.
			switch {
			case name == "g" && strings.Contains(classes, " node "):
				kind := "graphviz"
				nm := ""
				if m := mermaidNodeRE.FindStringSubmatch(f.id); m != nil {
					kind, nm = "mermaid", m[1]
				}
				f.node = d.addNode(SVGNode{ID: f.id, Name: nm, Kind: kind, Line: line})
			case name == "g" && (strings.Contains(classes, " entity ") || attrs["data-entity"] != "" || attrs["data-qualified-name"] != ""):
				nm := firstNonEmpty(attrs["data-qualified-name"], attrs["data-entity"], f.id)
				f.node = d.addNode(SVGNode{ID: f.id, Name: nm, Kind: "plantuml", Line: line})
			case name == "g" && strings.Contains(classes, " edge "):
				f.edge = d.addRelation(SVGRelation{Source: "graphviz edge", Line: line})
			case (name == "g" || name == "path") && attrs["data-entity-1"] != "" && attrs["data-entity-2"] != "":
				f.edge = d.addRelation(SVGRelation{From: clip(attrs["data-entity-1"], maxExample), To: clip(attrs["data-entity-2"], maxExample), Source: "plantuml link", Line: line})
			case mermaidEdgeRE.MatchString(f.id) && (name == "path" || strings.Contains(classes, "link") || strings.Contains(classes, "edge")):
				m := mermaidEdgeRE.FindStringSubmatch(f.id)
				f.edge = d.addRelation(SVGRelation{From: clip(m[1], maxExample), To: clip(m[2], maxExample), Source: "mermaid edge id", Line: line})
			}
			if f.edge < 0 {
				src := firstNonEmpty(attrs["data-source"], attrs["data-from"], attrs["source"])
				dst := firstNonEmpty(attrs["data-target"], attrs["data-to"], attrs["target"])
				if src != "" && dst != "" && name != "a" {
					f.edge = d.addRelation(SVGRelation{From: clip(src, maxExample), To: clip(dst, maxExample), Label: clip(attrs["data-label"], maxExample), Source: "data attributes", Line: line})
				}
			}
			if f.node >= 0 {
				if f.id != "" {
					nodeByID[f.id] = f.node
				}
				f.group = firstNonEmpty(d.Nodes[f.node].Name, f.id)
			} else if name == "g" && f.id != "" && f.edge < 0 {
				f.group = f.id
			}
			if f.edge < 0 && (name == "line" || name == "path" || name == "polyline") &&
				(attrs["marker-end"] != "" || attrs["marker-start"] != "" || strings.Contains(attrs["style"], "marker")) {
				d.Connectors++
			}
			if !f.tx && f.edge < 0 && f.node < 0 && len(stack) > 0 {
				switch name {
				case "rect", "line", "polyline", "path":
					geom.element(name, attrs, line)
				case "text":
					f.gattrs = map[string]string{"x": attrs["x"], "y": attrs["y"], "text-anchor": attrs["text-anchor"]}
				}
			}
			for _, k := range []string{"aria-label", "data-label"} {
				if v := strings.TrimSpace(attrs[k]); v != "" {
					d.addLabel(SVGLabel{Text: clip(v, 300), Line: line, Group: f.group})
				}
			}
			if name == "text" || name == "title" || name == "desc" || len(stack) > 0 && stack[len(stack)-1].textBuf != nil {
				f.textBuf = &strings.Builder{}
			}
			if len(stack) > 0 && stack[len(stack)-1].name == "foreignobject" || len(stack) > 0 && stack[len(stack)-1].textBuf != nil {
				f.textBuf = &strings.Builder{}
			}
			if name == "foreignobject" {
				f.textBuf = &strings.Builder{}
			}
			stack = append(stack, f)
		case xml.CharData:
			if len(stack) > 0 {
				top := stack[len(stack)-1]
				if top.textBuf != nil && top.textBuf.Len() < 4096 {
					top.textBuf.Write(t)
					if top.name == "tspan" || top.name != "text" {
						top.textBuf.WriteByte(' ')
					}
				}
			}
		case xml.EndElement:
			if len(stack) == 0 {
				break
			}
			f := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			var parent *svgFrame
			if len(stack) > 0 {
				parent = stack[len(stack)-1]
			}
			text := ""
			if f.textBuf != nil {
				text = strings.Join(strings.Fields(f.textBuf.String()), " ")
			}
			// Text bubbles up to an enclosing collector (tspan -> text, div -> foreignObject).
			if parent != nil && parent.textBuf != nil && f.name != "title" && f.name != "desc" {
				if text != "" {
					parent.textBuf.WriteString(text + " ")
				}
				break
			}
			if text == "" {
				break
			}
			switch f.name {
			case "title":
				if parent == nil || parent.name == "svg" && len(stack) == 1 {
					if d.Title == "" {
						d.Title = clip(text, 300)
					}
					break
				}
				// Graphviz titles name the node or edge.
				if parent.node >= 0 && d.Nodes[parent.node].Name == "" {
					d.Nodes[parent.node].Name = clip(text, maxExample)
					parent.group = d.Nodes[parent.node].Name
				} else if parent.edge >= 0 && d.Relations[parent.edge].From == "" {
					if m := gvEdgeRE.FindStringSubmatch(text); m != nil {
						d.Relations[parent.edge].From, d.Relations[parent.edge].To = clip(m[1], maxExample), clip(m[3], maxExample)
					}
				} else {
					d.addLabel(SVGLabel{Text: clip(text, 300), Line: f.line, Group: f.group})
				}
			case "desc":
				if d.Desc == "" && (parent == nil || parent.name == "svg") {
					d.Desc = clip(text, 500)
				}
			default:
				d.addLabel(SVGLabel{Text: clip(text, 300), Line: f.line, Group: f.group})
				if f.gattrs != nil {
					geom.text(f.gattrs, text)
				}
				// The first label inside a node or an edge names it.
				for i := len(stack) - 1; i >= 0; i-- {
					if stack[i].node >= 0 {
						if d.Nodes[stack[i].node].Label == "" {
							d.Nodes[stack[i].node].Label = clip(text, maxExample)
						}
						break
					}
					if stack[i].edge >= 0 {
						if d.Relations[stack[i].edge].Label == "" {
							d.Relations[stack[i].edge].Label = clip(text, maxExample)
						}
						break
					}
				}
			}
		}
	}
	if drawio != "" {
		d.parseDrawio(drawio, note)
	} else if len(d.Relations) == 0 && len(geom.arrows) > 0 {
		// Only for drawings that declare nothing: declared relations win.
		rels, unresolved := geom.resolve()
		d.Inferred = rels
		d.Connectors = max(0, d.Connectors-(len(geom.arrows)-unresolved))
	}
	// Mermaid edges name node ids; show the labels the nodes carry.
	names := map[string]string{}
	for _, n := range d.Nodes {
		if n.Name != "" && n.Label != "" {
			names[n.Name] = n.Label
		}
	}
	for i, r := range d.Relations {
		if l, ok := names[r.From]; ok {
			d.Relations[i].From = l + " (" + r.From + ")"
		}
		if l, ok := names[r.To]; ok {
			d.Relations[i].To = l + " (" + r.To + ")"
		}
	}
	// Drop edge frames that never got endpoints.
	kept := d.Relations[:0]
	for _, r := range d.Relations {
		if r.From != "" && r.To != "" {
			kept = append(kept, r)
		} else {
			d.Connectors++
		}
	}
	d.Relations = kept
	sort.Strings(d.Security)
	return d
}

func (d *SVGDoc) addNode(n SVGNode) int {
	if len(d.Nodes) >= maxSVGNodes {
		d.Partial = true
		return -1
	}
	n.ID = clip(n.ID, maxExample)
	n.Name = clip(n.Name, maxExample)
	d.Nodes = append(d.Nodes, n)
	return len(d.Nodes) - 1
}

func (d *SVGDoc) addRelation(r SVGRelation) int {
	if len(d.Relations) >= maxSVGRelations {
		d.Partial = true
		return -1
	}
	d.Relations = append(d.Relations, r)
	return len(d.Relations) - 1
}

func (d *SVGDoc) addLabel(l SVGLabel) {
	if len(d.Labels) >= maxSVGLabels {
		d.Partial = true
		return
	}
	d.Labels = append(d.Labels, l)
}

// parseDrawio reads the mxGraph model a draw.io export keeps in the root's
// content attribute: vertices with their values and edges with source and
// target. Compressed diagrams (base64 + raw deflate + URL encoding) are
// inflated with a size cap.
func (d *SVGDoc) parseDrawio(content string, note func(string)) {
	cells := map[string]string{}
	type edge struct{ src, dst, label string }
	var edges []edge
	var walk func(data []byte, depth int)
	walk = func(data []byte, depth int) {
		if depth > 2 {
			return
		}
		dec := newSVGDecoder(data)
		inDiagram := false
		var diagramText strings.Builder
		for {
			tok, err := dec.Token()
			if err != nil {
				break
			}
			switch t := tok.(type) {
			case xml.StartElement:
				name := strings.ToLower(t.Name.Local)
				a := map[string]string{}
				for _, at := range t.Attr {
					a[strings.ToLower(at.Name.Local)] = at.Value
				}
				switch name {
				case "diagram":
					inDiagram = true
					diagramText.Reset()
				case "mxcell", "usercontrol", "object":
					id := a["id"]
					label := firstNonEmpty(a["value"], a["label"])
					if a["edge"] == "1" || a["source"] != "" && a["target"] != "" {
						edges = append(edges, edge{a["source"], a["target"], label})
					} else if id != "" && label != "" {
						cells[id] = htmlText(label)
					}
				}
			case xml.CharData:
				if inDiagram && diagramText.Len() < maxDrawioBytes {
					diagramText.Write(t)
				}
			case xml.EndElement:
				if strings.ToLower(t.Name.Local) == "diagram" {
					inDiagram = false
					if inner := inflateDrawio(strings.TrimSpace(diagramText.String())); inner != nil {
						walk(inner, depth+1)
					}
				}
			}
		}
	}
	walk([]byte(content), 0)
	for id, label := range cells {
		d.addNode(SVGNode{ID: id, Label: clip(label, maxExample), Kind: "drawio"})
	}
	sort.Slice(d.Nodes, func(i, j int) bool {
		if d.Nodes[i].Kind != d.Nodes[j].Kind {
			return d.Nodes[i].Kind < d.Nodes[j].Kind
		}
		return d.Nodes[i].ID < d.Nodes[j].ID
	})
	for _, e := range edges {
		from, to := firstNonEmpty(cells[e.src], e.src), firstNonEmpty(cells[e.dst], e.dst)
		if from == "" || to == "" {
			d.Connectors++
			continue
		}
		d.addRelation(SVGRelation{From: clip(from, maxExample), To: clip(to, maxExample), Label: clip(htmlText(e.label), maxExample), Source: "draw.io model"})
	}
	if len(edges) > 0 || len(cells) > 0 {
		note("draw.io model read from the content attribute (data only)")
	}
}

// inflateDrawio decodes a compressed draw.io diagram; nil when it is not one.
func inflateDrawio(s string) []byte {
	if s == "" || strings.HasPrefix(s, "<") {
		if strings.HasPrefix(s, "<") {
			return []byte(s)
		}
		return nil
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil
	}
	out, err := io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(raw)), maxDrawioBytes+1))
	if err != nil || len(out) > maxDrawioBytes {
		return nil
	}
	if dec, err := url.QueryUnescape(string(out)); err == nil {
		return []byte(dec)
	}
	return out
}

var tagRE = regexp.MustCompile(`<[^>]*>`)

// htmlText strips markup from a draw.io HTML label.
func htmlText(s string) string {
	s = tagRE.ReplaceAllString(s, " ")
	r := strings.NewReplacer("&nbsp;", " ", "&amp;", "&", "&lt;", "<", "&gt;", ">", "&quot;", `"`, "&#39;", "'")
	return strings.Join(strings.Fields(r.Replace(s)), " ")
}

func firstNonEmpty(vs ...string) string {
	for _, v := range vs {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func lastSeg(ns string) string {
	ns = strings.TrimRight(ns, "/")
	if i := strings.LastIndexAny(ns, "/:"); i >= 0 {
		return ns[i+1:]
	}
	return ns
}

// ---- sanitizer -----------------------------------------------------------------------

// svgAllowed lists the elements kept by SanitizeSVG: shapes, text, grouping
// and paint servers. Everything else (script, foreignObject, image, a,
// iframe, animation, ...) is dropped with its content, except a, switch and
// foreignObject text which are kept as plain groups / text. A <style> sheet is
// rebuilt from its plain presentation rules only (sanitizeCSS), so the
// rendering keeps the diagram's colors without anything that could load.
var svgAllowed = map[string]bool{
	"svg": true, "g": true, "defs": true, "title": true, "desc": true, "symbol": true, "use": true, "switch": true,
	"rect": true, "circle": true, "ellipse": true, "line": true, "polyline": true, "polygon": true, "path": true,
	"text": true, "tspan": true, "textpath": true, "marker": true,
	"lineargradient": true, "radialgradient": true, "stop": true, "clippath": true, "mask": true, "pattern": true,
}

// svgAttrDenied are attributes never copied, whatever their value.
func svgAttrDenied(k string) bool {
	return strings.HasPrefix(k, "on") || k == "content" || k == "requiredextensions" || k == "systemlanguage"
}

// SanitizeSVG rebuilds the document from an allowlist of elements and
// attributes, for local rasterization only. Removed: scripts, event
// handlers, CSS with url() other than #fragment, at-rules and properties
// outside a presentation allowlist, foreignObject
// (its text is kept as a <text> element), images, links (their content is
// kept), and every href that is not a #fragment. The original file is never
// changed; the result references nothing outside itself.
func SanitizeSVG(data []byte) ([]byte, error) {
	if len(data) > MaxSVGBytes {
		return nil, errors.New("SVG too large")
	}
	dec := newSVGDecoder(data)
	var out bytes.Buffer
	enc := xml.NewEncoder(&out)
	type frame struct {
		keep    bool // element written
		drop    bool // element and content dropped
		foreign bool // collecting text of a foreignObject
		style   bool // collecting a <style> sheet
		x, y    string
	}
	var stack []frame
	var foreignText, styleText strings.Builder
	dropping := 0
	root := false
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			if !root {
				return nil, err
			}
			break // keep what was well formed; the encoder closes nothing, so stop here
		}
		switch t := tok.(type) {
		case xml.StartElement:
			name := strings.ToLower(t.Name.Local)
			if len(stack) >= maxSVGDepth {
				return nil, errors.New("element nesting too deep")
			}
			if dropping > 0 {
				dropping++
				stack = append(stack, frame{drop: true})
				continue
			}
			inForeign := len(stack) > 0 && stack[len(stack)-1].foreign
			if inForeign {
				stack = append(stack, frame{foreign: true})
				continue
			}
			if inStyle := len(stack) > 0 && stack[len(stack)-1].style; inStyle {
				dropping = 1 // markup inside a style sheet
				stack = append(stack, frame{drop: true})
				continue
			}
			if name == "style" && root {
				styleText.Reset()
				stack = append(stack, frame{style: true})
				continue
			}
			if name == "foreignobject" {
				fx, fy := attrVal(t, "x"), attrVal(t, "y")
				foreignText.Reset()
				stack = append(stack, frame{foreign: true, x: fx, y: fy})
				continue
			}
			if name == "a" {
				// Keep the content, drop the link.
				name = "g"
			}
			if !svgAllowed[name] {
				dropping = 1
				stack = append(stack, frame{drop: true})
				continue
			}
			se := xml.StartElement{Name: xml.Name{Local: svgCanonicalName(name)}}
			if name == "svg" && !root {
				se.Attr = append(se.Attr, xml.Attr{Name: xml.Name{Local: "xmlns"}, Value: "http://www.w3.org/2000/svg"})
				root = true
			}
			for _, a := range t.Attr {
				k := strings.ToLower(a.Name.Local)
				if a.Name.Space == "xmlns" || k == "xmlns" || svgAttrDenied(k) {
					continue
				}
				v := a.Value
				if k == "href" {
					if !strings.HasPrefix(strings.TrimSpace(v), "#") {
						continue
					}
				}
				if a.Name.Space != "" && !strings.Contains(a.Name.Space, "w3.org/2000/svg") && k != "href" && a.Name.Space != "http://www.w3.org/XML/1998/namespace" {
					continue // foreign-namespace attributes (draw.io, inkscape, ...)
				}
				low := strings.ToLower(v)
				if strings.Contains(low, "javascript:") || strings.Contains(low, "@import") || strings.Contains(low, "expression(") {
					continue
				}
				if strings.Contains(low, "url(") && !cssOnlyFragments(v) {
					continue
				}
				se.Attr = append(se.Attr, xml.Attr{Name: xml.Name{Local: a.Name.Local}, Value: v})
			}
			if err := enc.EncodeToken(se); err != nil {
				return nil, err
			}
			stack = append(stack, frame{keep: true})
		case xml.EndElement:
			if len(stack) == 0 {
				continue
			}
			f := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			switch {
			case f.drop:
				dropping--
			case f.style:
				// Only plain presentation rules survive (sanitizeCSS).
				if css, _ := sanitizeCSS(styleText.String()); css != "" {
					se := xml.StartElement{Name: xml.Name{Local: "style"}}
					if err := enc.EncodeToken(se); err != nil {
						return nil, err
					}
					if err := enc.EncodeToken(xml.CharData(css)); err != nil {
						return nil, err
					}
					if err := enc.EncodeToken(se.End()); err != nil {
						return nil, err
					}
				}
			case f.foreign && (len(stack) == 0 || !stack[len(stack)-1].foreign):
				// End of a foreignObject: its text becomes a <text> element.
				txt := strings.Join(strings.Fields(foreignText.String()), " ")
				if txt != "" {
					te := xml.StartElement{Name: xml.Name{Local: "text"}, Attr: []xml.Attr{
						{Name: xml.Name{Local: "x"}, Value: numOr(f.x, "0")}, {Name: xml.Name{Local: "y"}, Value: numOr(f.y, "0")},
						{Name: xml.Name{Local: "font-size"}, Value: "12"}, {Name: xml.Name{Local: "dy"}, Value: "1em"}}}
					if err := enc.EncodeToken(te); err != nil {
						return nil, err
					}
					if err := enc.EncodeToken(xml.CharData(txt)); err != nil {
						return nil, err
					}
					if err := enc.EncodeToken(te.End()); err != nil {
						return nil, err
					}
				}
			case f.foreign:
				foreignText.WriteByte(' ')
			case f.keep:
				if err := enc.EncodeToken(xml.EndElement{Name: xml.Name{Local: svgCanonicalNameFromEnd(t.Name.Local)}}); err != nil {
					return nil, err
				}
			}
		case xml.CharData:
			if dropping > 0 {
				continue
			}
			if len(stack) > 0 && stack[len(stack)-1].foreign {
				if foreignText.Len() < 4096 {
					foreignText.Write(t)
				}
				continue
			}
			if len(stack) > 0 && stack[len(stack)-1].style {
				if styleText.Len() < 256<<10 {
					styleText.Write(t)
				}
				continue
			}
			if len(stack) > 0 {
				if err := enc.EncodeToken(xml.CharData(t)); err != nil {
					return nil, err
				}
			}
		}
	}
	if !root {
		return nil, errors.New("no <svg> root element")
	}
	if err := enc.Flush(); err != nil {
		return nil, err
	}
	// Close any element left open by a truncated document.
	res := out.Bytes()
	open := 0
	for _, f := range stack {
		if f.keep {
			open++
		}
	}
	if open > 0 {
		return nil, errors.New("the SVG is not well formed")
	}
	return res, nil
}

var svgCanonical = map[string]string{"textpath": "textPath", "lineargradient": "linearGradient", "radialgradient": "radialGradient", "clippath": "clipPath"}

func svgCanonicalName(lower string) string {
	if c, ok := svgCanonical[lower]; ok {
		return c
	}
	return lower
}

func svgCanonicalNameFromEnd(name string) string {
	low := strings.ToLower(name)
	if low == "a" {
		return "g"
	}
	return svgCanonicalName(low)
}

func attrVal(t xml.StartElement, k string) string {
	for _, a := range t.Attr {
		if strings.EqualFold(a.Name.Local, k) {
			return a.Value
		}
	}
	return ""
}

var numRE2 = regexp.MustCompile(`^-?\d+(\.\d+)?$`)

func numOr(v, def string) string {
	if numRE2.MatchString(strings.TrimSpace(v)) {
		return strings.TrimSpace(v)
	}
	return def
}

func cssOnlyFragments(v string) bool {
	for _, m := range cssURLRE.FindAllStringSubmatch(v, -1) {
		if !strings.HasPrefix(m[1], "#") {
			return false
		}
	}
	return true
}

// ---- analyzer integration -------------------------------------------------------

// svg profiles an SVG for analyze_attachment: one record per text label.
func (a *analyzer) svg() error {
	d, err := ParseSVG(a.br)
	if err != nil {
		return err
	}
	a.p.RecordUnit = "text label"
	a.p.Partial = d.Partial
	// One raw chunk: the XML itself, for read_chunk.
	a.p.Chunks = []Chunk{{Index: 0, Offset: 0, Length: a.p.Size}}
	if d.ParseError != "" {
		a.addError("%s", d.ParseError)
	}
	for _, l := range d.Labels {
		a.p.Records++
		txt := l.Text
		if l.Group != "" {
			txt = "[" + l.Group + "] " + txt
		}
		key := txt
		a.dd.add([]byte(key), func() string { return fmt.Sprintf("[line %d] %s", l.Line, txt) })
	}
	a.p.Structure = map[string]any{
		"title": d.Title, "desc": d.Desc, "width": d.Width, "height": d.Height, "view_box": d.ViewBox,
		"elements": d.Elements, "nodes": firstN(d.Nodes, 200), "relations": firstN(d.Relations, 200),
		"unresolved_connectors": d.Connectors, "links": d.Links, "security_notes": d.Security,
	}
	return nil
}

func firstN[T any](s []T, n int) []T {
	if len(s) > n {
		return s[:n]
	}
	return s
}
