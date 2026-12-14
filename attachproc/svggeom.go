package attachproc

import (
	"encoding/xml"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Connections inferred from the drawing, without a model.
//
// Hand-drawn diagrams (and generators that emit plain shapes) declare no
// relations: an arrow is a <line>, <polyline> or <path> with a marker, a box is
// a <rect> and its name is the text drawn inside it. When neither the arrow
// nor any ancestor is transformed, the coordinates are absolute, so code can
// match each arrow end to the box it touches, or to the lifeline (a dashed
// vertical line hanging from a box, as in sequence diagrams) it ends on, and
// take the label drawn next to the arrow. The result is an inference from
// geometry, kept apart from declared relations and marked as such; arrows
// whose ends match no box stay counted as unresolved.

const (
	geomTol      = 14.0 // px an arrow end may stop short of a box edge
	geomLabelMax = 30.0 // px between an arrow and its label
	maxGeomItems = 4000
)

type geomBox struct {
	x, y, w, h float64
	line       int
	name       string
	leaf       bool // contains no other box
}

func (b *geomBox) contains(x, y, tol float64) bool {
	return x >= b.x-tol && x <= b.x+b.w+tol && y >= b.y-tol && y <= b.y+b.h+tol
}

func (b *geomBox) area() float64 { return b.w * b.h }

type geomText struct {
	x, y   float64
	text   string
	anchor string // text-anchor: start | middle | end
	used   bool   // names a box
}

type geomSeg struct {
	pts        [][2]float64
	start, end bool // markers
	line       int
}

type svgGeom struct {
	boxes  []*geomBox
	texts  []*geomText
	arrows []*geomSeg
	plain  []*geomSeg // lines without markers (lifelines)
}

func (g *svgGeom) full() bool {
	return len(g.boxes)+len(g.texts)+len(g.arrows)+len(g.plain) >= maxGeomItems
}

func geomNum(v string) (float64, bool) {
	v = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(v), "px"))
	if v == "" {
		return 0, false
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	return f, true
}

// element records the geometry of one untransformed element.
func (g *svgGeom) element(name string, attrs map[string]string, line int) {
	if g.full() {
		return
	}
	marker := func() (bool, bool) {
		st := attrs["style"]
		return attrs["marker-start"] != "" || strings.Contains(st, "marker-start"),
			attrs["marker-end"] != "" || strings.Contains(st, "marker-end")
	}
	add := func(pts [][2]float64) {
		if len(pts) < 2 {
			return
		}
		s, e := marker()
		seg := &geomSeg{pts: pts, start: s, end: e, line: line}
		if s || e {
			g.arrows = append(g.arrows, seg)
		} else {
			g.plain = append(g.plain, seg)
		}
	}
	switch name {
	case "rect":
		x, _ := geomNum(attrs["x"])
		y, _ := geomNum(attrs["y"])
		w, okw := geomNum(attrs["width"])
		h, okh := geomNum(attrs["height"])
		if okw && okh && w > 4 && h > 4 {
			g.boxes = append(g.boxes, &geomBox{x: x, y: y, w: w, h: h, line: line})
		}
	case "line":
		x1, _ := geomNum(attrs["x1"])
		y1, _ := geomNum(attrs["y1"])
		x2, _ := geomNum(attrs["x2"])
		y2, _ := geomNum(attrs["y2"])
		add([][2]float64{{x1, y1}, {x2, y2}})
	case "polyline":
		add(parsePoints(attrs["points"]))
	case "path":
		add(pathPoints(attrs["d"]))
	}
}

var geomNumRE = regexp.MustCompile(`[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?`)

func parsePoints(s string) [][2]float64 {
	nums := geomNumRE.FindAllString(s, 2*maxGeomItems)
	var out [][2]float64
	for i := 0; i+1 < len(nums); i += 2 {
		x, _ := strconv.ParseFloat(nums[i], 64)
		y, _ := strconv.ParseFloat(nums[i+1], 64)
		out = append(out, [2]float64{x, y})
	}
	return out
}

var pathTokRE = regexp.MustCompile(`[MmLlHhVvCcSsQqTtAaZz]|[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?`)

// pathPoints returns the end points of the segments of a path (curves reduced
// to their end points): enough to know where an arrow starts and ends.
func pathPoints(d string) [][2]float64 {
	toks := pathTokRE.FindAllString(d, 8*maxGeomItems)
	var out [][2]float64
	var cx, cy, sx, sy float64
	cmd := byte(0)
	params := map[byte]int{'M': 2, 'L': 2, 'H': 1, 'V': 1, 'C': 6, 'S': 4, 'Q': 4, 'T': 2, 'A': 7}
	var buf []float64
	for _, t := range toks {
		if len(t) == 1 && strings.ContainsAny(t, "MmLlHhVvCcSsQqTtAaZz") {
			if cmd == 0 && t != "M" && t != "m" {
				return nil // a path starts with a moveto
			}
			cmd = t[0]
			buf = buf[:0]
			if cmd == 'Z' || cmd == 'z' {
				cx, cy = sx, sy
				out = append(out, [2]float64{cx, cy})
			}
			continue
		}
		if cmd == 0 {
			return nil
		}
		v, err := strconv.ParseFloat(t, 64)
		if err != nil {
			return nil
		}
		buf = append(buf, v)
		up := cmd &^ 0x20
		n := params[up]
		if n == 0 || len(buf) < n {
			continue
		}
		rel := cmd >= 'a'
		switch up {
		case 'H':
			if rel {
				cx += buf[0]
			} else {
				cx = buf[0]
			}
		case 'V':
			if rel {
				cy += buf[0]
			} else {
				cy = buf[0]
			}
		default:
			x, y := buf[n-2], buf[n-1]
			if rel {
				cx, cy = cx+x, cy+y
			} else {
				cx, cy = x, y
			}
		}
		out = append(out, [2]float64{cx, cy})
		if up == 'M' {
			sx, sy = cx, cy
			// Further pairs after M are implicit line-tos.
			if rel {
				cmd = 'l'
			} else {
				cmd = 'L'
			}
		}
		buf = buf[:0]
		if len(out) > maxGeomItems {
			return out
		}
	}
	return out
}

func (g *svgGeom) text(attrs map[string]string, text string) {
	if g.full() || text == "" {
		return
	}
	x, okx := geomNum(firstNum(attrs["x"]))
	y, oky := geomNum(firstNum(attrs["y"]))
	if !okx || !oky {
		return
	}
	g.texts = append(g.texts, &geomText{x: x, y: y, text: text, anchor: strings.TrimSpace(attrs["text-anchor"])})
}

// firstNum takes the first coordinate of a list ("10 20 30" in <text x>).
func firstNum(s string) string {
	if f := strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == ',' }); len(f) > 0 {
		return f[0]
	}
	return ""
}

// resolve matches arrows to boxes and returns the inferred relations and
// the number of arrows it could not resolve.
func (g *svgGeom) resolve() ([]SVGRelation, int) {
	if len(g.arrows) == 0 || len(g.boxes) == 0 {
		return nil, len(g.arrows)
	}
	// A box is named by the topmost text whose anchor point lies inside it
	// and inside no smaller box.
	for _, b := range g.boxes {
		b.leaf = true
		for _, o := range g.boxes {
			if o != b && o.area() < b.area() && b.contains(o.x+o.w/2, o.y+o.h/2, 0) {
				b.leaf = false
				break
			}
		}
	}
	owner := map[*geomText]*geomBox{}
	for _, t := range g.texts {
		if b := g.smallestAt(t.x, t.y-4, 0); b != nil {
			owner[t] = b
		}
	}
	nameBoxes := func(leaf bool) {
		for _, b := range g.boxes {
			if b.leaf != leaf {
				continue
			}
			var best *geomText
			for _, t := range g.texts {
				if !t.used && owner[t] == b && (best == nil || t.y < best.y) {
					best = t
				}
			}
			if best != nil {
				b.name = clip(best.text, maxExample)
				best.used = true
			}
		}
	}
	// Leaf boxes first, then arrow labels, then containers (a zone is named
	// by what is left, usually its caption, never by an arrow's label).
	nameBoxes(true)
	labels := map[*geomSeg]string{}
	for _, a := range g.arrows {
		if t := g.labelFor(a, owner); t != nil {
			labels[a] = t.text
			t.used = true
		}
	}
	nameBoxes(false)
	// Lifelines: vertical lines without markers that start at a box's bottom.
	type lifeline struct {
		x, y1, y2 float64
		box       *geomBox
	}
	var lifes []lifeline
	for _, s := range g.plain {
		if len(s.pts) != 2 || math.Abs(s.pts[0][0]-s.pts[1][0]) > 1 {
			continue
		}
		x, y1, y2 := s.pts[0][0], math.Min(s.pts[0][1], s.pts[1][1]), math.Max(s.pts[0][1], s.pts[1][1])
		for _, b := range g.boxes {
			if b.name != "" && x > b.x && x < b.x+b.w && math.Abs(y1-(b.y+b.h)) <= geomTol {
				lifes = append(lifes, lifeline{x: x, y1: y1, y2: y2, box: b})
				break
			}
		}
	}
	endBox := func(p [2]float64) *geomBox {
		if b := g.smallestNamedAt(p[0], p[1], geomTol); b != nil {
			return b
		}
		for _, l := range lifes {
			if math.Abs(p[0]-l.x) <= geomTol && p[1] >= l.y1-geomTol && p[1] <= l.y2+geomTol {
				return l.box
			}
		}
		return nil
	}
	var rels []SVGRelation
	unresolved := 0
	seen := map[string]bool{}
	for _, a := range g.arrows {
		from, to := endBox(a.pts[0]), endBox(a.pts[len(a.pts)-1])
		if from == nil || to == nil || from == to {
			unresolved++
			continue
		}
		if a.start && !a.end {
			from, to = to, from
		}
		label := labels[a]
		if a.start && a.end {
			label = strings.TrimSpace(label + " (both directions)")
		}
		k := from.name + "\x00" + to.name + "\x00" + label
		if seen[k] {
			continue
		}
		seen[k] = true
		rels = append(rels, SVGRelation{From: from.name, To: to.name, Label: clip(label, maxExample), Source: "geometry (inferred from the drawing)", Line: a.line})
	}
	sort.SliceStable(rels, func(i, j int) bool { return rels[i].Line < rels[j].Line })
	return rels, unresolved
}

func (g *svgGeom) smallestAt(x, y, tol float64) *geomBox {
	var best *geomBox
	for _, b := range g.boxes {
		if b.contains(x, y, tol) && (best == nil || b.area() < best.area()) {
			best = b
		}
	}
	return best
}

// smallestNamedAt prefers boxes that contain the point; within the
// tolerance band it takes the nearest leaf box.
func (g *svgGeom) smallestNamedAt(x, y, tol float64) *geomBox {
	var best *geomBox
	for _, b := range g.boxes {
		if b.name != "" && b.contains(x, y, 0) && (best == nil || b.area() < best.area()) {
			best = b
		}
	}
	if best != nil && best.leaf {
		return best
	}
	var near *geomBox
	nd := tol + 1
	for _, b := range g.boxes {
		if b.name == "" || !b.leaf || !b.contains(x, y, tol) {
			continue
		}
		dx := math.Max(0, math.Max(b.x-x, x-(b.x+b.w)))
		dy := math.Max(0, math.Max(b.y-y, y-(b.y+b.h)))
		if d := math.Hypot(dx, dy); d < nd {
			near, nd = b, d
		}
	}
	if near != nil {
		return near
	}
	return best
}

// labelFor is the closest text to the arrow that names no box and sits in no
// leaf box (a description inside a box is not an arrow label).
func (g *svgGeom) labelFor(a *geomSeg, owner map[*geomText]*geomBox) *geomText {
	var best *geomText
	bd := geomLabelMax
	for _, t := range g.texts {
		if t.used {
			continue
		}
		if b := owner[t]; b != nil && b.leaf {
			continue
		}
		// A label's anchor is its baseline start, middle or end: compare the
		// point slightly above the baseline.
		if d := distToPolyline(t.x, t.y-5, a.pts); d < bd {
			best, bd = t, d
		}
	}
	return best
}

func distToPolyline(x, y float64, pts [][2]float64) float64 {
	best := math.Inf(1)
	for i := 0; i+1 < len(pts); i++ {
		best = math.Min(best, distToSeg(x, y, pts[i], pts[i+1]))
	}
	return best
}

func distToSeg(x, y float64, a, b [2]float64) float64 {
	dx, dy := b[0]-a[0], b[1]-a[1]
	l := dx*dx + dy*dy
	t := 0.0
	if l > 0 {
		t = math.Max(0, math.Min(1, ((x-a[0])*dx+(y-a[1])*dy)/l))
	}
	return math.Hypot(x-(a[0]+t*dx), y-(a[1]+t*dy))
}

// ---- styles for local rendering ---------------------------------------------------

// cssPropAllowed lists the presentation properties a sanitized <style> keeps.
var cssPropAllowed = map[string]bool{
	"fill": true, "fill-opacity": true, "fill-rule": true, "stroke": true, "stroke-width": true, "stroke-opacity": true,
	"stroke-dasharray": true, "stroke-dashoffset": true, "stroke-linecap": true, "stroke-linejoin": true, "stroke-miterlimit": true,
	"opacity": true, "font-family": true, "font-size": true, "font-weight": true, "font-style": true, "font-variant": true,
	"text-anchor": true, "dominant-baseline": true, "alignment-baseline": true, "baseline-shift": true, "letter-spacing": true,
	"word-spacing": true, "text-decoration": true, "display": true, "visibility": true, "color": true, "white-space": true,
	"marker-start": true, "marker-mid": true, "marker-end": true, "paint-order": true, "vector-effect": true,
	"stop-color": true, "stop-opacity": true, "shape-rendering": true, "text-rendering": true, "rx": true, "ry": true,
}

var (
	cssSelectorRE = regexp.MustCompile(`^[A-Za-z0-9_\-.#,:>+~*\s()]+$`)
	cssValueBad   = regexp.MustCompile(`(?i)url\(|expression|javascript:|@|\\|<|behavior|binding|image|var\(`)
	cssColorRE    = regexp.MustCompile(`^(#[0-9A-Fa-f]{3,8}|rgba?\(\s*[0-9.]+%?\s*,\s*[0-9.]+%?\s*,\s*[0-9.]+%?\s*(,\s*[0-9.]+%?\s*)?\)|[a-zA-Z]{3,20})$`)
	cssCommentRE  = regexp.MustCompile(`(?s)/\*.*?\*/`)
)

// sanitizeCSS keeps simple rules (plain selectors, allowlisted properties,
// values without url(), escapes or at-rules) so a local rendering keeps the
// diagram's colors. It also returns the root background color, if the style
// sets one on svg, for the rasterizer.
func sanitizeCSS(css string) (string, string) {
	css = cssCommentRE.ReplaceAllString(css, " ")
	if strings.Contains(css, "@") {
		// At-rules (@import, @font-face, @media ...) are dropped whole; a
		// stylesheet using them is kept only for its plain rules before them.
		css = css[:strings.Index(css, "@")]
	}
	var out strings.Builder
	bg := ""
	for _, rule := range strings.Split(css, "}") {
		i := strings.Index(rule, "{")
		if i < 0 {
			continue
		}
		sel := strings.TrimSpace(rule[:i])
		if sel == "" || !cssSelectorRE.MatchString(sel) || len(sel) > 300 {
			continue
		}
		var decls []string
		for _, d := range strings.Split(rule[i+1:], ";") {
			k, v, ok := strings.Cut(d, ":")
			if !ok {
				continue
			}
			k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
			if v == "" || len(v) > 200 || cssValueBad.MatchString(v) {
				continue
			}
			if (k == "background" || k == "background-color") && strings.TrimSpace(strings.ToLower(sel)) == "svg" && cssColorRE.MatchString(v) {
				bg = v
				continue
			}
			if !cssPropAllowed[k] {
				continue
			}
			decls = append(decls, k+":"+v)
		}
		if len(decls) > 0 {
			out.WriteString(sel + "{" + strings.Join(decls, ";") + "}\n")
		}
		if out.Len() > 64<<10 {
			break
		}
	}
	return out.String(), bg
}

// SVGBackground returns the background color a diagram's own style gives its
// root element (svg{background:...}), validated as a plain color, or "".
func SVGBackground(data []byte) string {
	dec := newSVGDecoder(data)
	inStyle := false
	var b strings.Builder
	for i := 0; i < 200000; i++ {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			inStyle = strings.EqualFold(t.Name.Local, "style")
		case xml.EndElement:
			if inStyle {
				_, bg := sanitizeCSS(b.String())
				if bg != "" {
					return bg
				}
				b.Reset()
			}
			inStyle = false
		case xml.CharData:
			if inStyle && b.Len() < 256<<10 {
				b.Write(t)
			}
		}
	}
	return ""
}
