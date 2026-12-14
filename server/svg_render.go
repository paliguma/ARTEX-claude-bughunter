package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/attachproc"
	actool "github.com/Autumn-27/norma/tool"
)

// Local SVG to PNG rendering, optional, for vision models.
//
// The input is never the uploaded file: attachproc.SanitizeSVG rebuilds it
// from an allowlist (no script, style, foreignObject, image, link, or href
// other than #fragment), so the rasterizer sees a self-contained drawing.
// rsvg-convert (librsvg, no script engine) reads it on stdin, so no relative
// path can resolve either; it runs with an empty environment, a timeout and a
// capped output. Without rsvg-convert the review continues from the text
// extracted by code. The original SVG is never changed.

const (
	svgRenderTimeout = 20 * time.Second
	svgRenderWidth   = "1600"
	svgRenderSmall   = "1000"  // second try when the PNG is larger than svgRenderSoftMax
	svgRenderSoftMax = 4 << 20 // vision endpoints often refuse larger images
	svgRenderMaxPNG  = 8 << 20
)

// svgRenderVersion invalidates renderings made by an older sanitizer (v1
// dropped every style sheet, which drew most diagrams as black boxes).
const svgRenderVersion = ":r2"

var errNoRasterizer = errors.New("rsvg-convert is not installed: diagrams are analyzed from their extracted text only")

type cappedBuffer struct {
	bytes.Buffer
	limit int
	over  bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if c.Len()+len(p) > c.limit {
		c.over = true
		return 0, errors.New("output too large")
	}
	return c.Buffer.Write(p)
}

// rasterizeSVG renders sanitized SVG bytes to PNG on a white background.
func rasterizeSVG(ctx context.Context, sanitized []byte) ([]byte, error) {
	return rasterizeSVGOn(ctx, sanitized, "white", svgRenderWidth)
}

// rasterizeSVGOn renders on the given background (a color validated by
// attachproc.SVGBackground: light text drawn for a dark page stays legible).
func rasterizeSVGOn(ctx context.Context, sanitized []byte, background, width string) ([]byte, error) {
	if background == "" {
		background = "white"
	}
	bin, err := exec.LookPath("rsvg-convert")
	if err != nil {
		return nil, errNoRasterizer
	}
	ctx, cancel := context.WithTimeout(ctx, svgRenderTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "--format=png", "--width="+width, "--keep-aspect-ratio", "--background-color="+background)
	cmd.Stdin = bytes.NewReader(sanitized)
	out := &cappedBuffer{limit: svgRenderMaxPNG}
	var stderr cappedBuffer
	stderr.limit = 4 << 10
	cmd.Stdout, cmd.Stderr = out, &stderr
	cmd.Env = []string{}
	cmd.Dir = os.TempDir()
	if err := cmd.Run(); err != nil {
		if out.over {
			return nil, errors.New("rendered PNG larger than 8 MiB")
		}
		return nil, fmt.Errorf("rsvg-convert: %v %s", err, strings.TrimSpace(stderr.String()))
	}
	png := out.Bytes()
	if !bytes.HasPrefix(png, []byte("\x89PNG\r\n\x1a\n")) {
		return nil, errors.New("rsvg-convert produced no PNG")
	}
	return png, nil
}

// renderedName maps a set path to its PNG name in rendered/ (flat, unique).
func renderedName(p string) string {
	r := strings.NewReplacer("/", "__", " ", "_")
	return strings.TrimSuffix(r.Replace(p), path.Ext(p)) + ".png"
}

// renderDocsetDiagram sanitizes, renders and stores one diagram; it reuses a
// rendering of the same content.
func (s *Server) renderDocsetDiagram(ctx context.Context, dt *docText, rendered *os.Root, f *attachproc.DocFile) ([]byte, string, error) {
	name := renderedName(f.Path)
	shaName := name + ".sha256"
	if prev, err := rendered.ReadFile(shaName); err == nil && strings.TrimSpace(string(prev)) == f.SHA256+svgRenderVersion {
		if png, err := rendered.ReadFile(name); err == nil && len(png) > 0 {
			return png, "rendered/" + name, nil
		}
	}
	raw, err := dt.bytes(f.Path)
	if err != nil {
		return nil, "", err
	}
	clean, err := attachproc.SanitizeSVG(raw)
	if err != nil {
		return nil, "", fmt.Errorf("sanitize: %w", err)
	}
	bg := attachproc.SVGBackground(raw)
	png, err := rasterizeSVGOn(ctx, clean, bg, svgRenderWidth)
	if err == nil && len(png) > svgRenderSoftMax {
		if small, err2 := rasterizeSVGOn(ctx, clean, bg, svgRenderSmall); err2 == nil {
			png = small
		}
	}
	if err != nil {
		return nil, "", err
	}
	if err := writeRootFile(rendered, name, png); err != nil {
		return nil, "", err
	}
	_ = writeRootFile(rendered, shaName, []byte(f.SHA256+svgRenderVersion))
	return png, "rendered/" + name, nil
}

// docsetRenderDiagrams renders every diagram of a set locally (no model).
func (s *Server) docsetRenderDiagrams(ctx context.Context, convID int64, name string) (actool.Result, error) {
	set, x, err := s.loadDocset(convID, name)
	if err != nil {
		return actool.Errorf("Error: " + err.Error()), nil
	}
	defer set.Close()
	dt, err := newDocText(set, x)
	if err != nil {
		return actool.Errorf("Error: " + err.Error()), nil
	}
	defer dt.Close()
	rendered, err := subRoot(set, "rendered")
	if err != nil {
		return actool.Errorf("Error: " + err.Error()), nil
	}
	defer rendered.Close()
	var b strings.Builder
	n := 0
	for i := range x.Files {
		f := &x.Files[i]
		if f.Kind != attachproc.DocSVG || f.DupOf != "" || f.Error != "" {
			continue
		}
		if ctx.Err() != nil {
			break
		}
		_, rel, err := s.renderDocsetDiagram(ctx, dt, rendered, f)
		if errors.Is(err, errNoRasterizer) {
			return actool.Errorf("Error: " + err.Error()), nil
		}
		if err != nil {
			fmt.Fprintf(&b, "- %s: not rendered: %v\n", f.Path, err)
			continue
		}
		n++
		fmt.Fprintf(&b, "- %s (%s) -> %s/%s\n", f.Path, f.DiagramID, s.docsetRel(convID, name), rel)
	}
	return actool.Text(fmt.Sprintf("%d diagram(s) rendered locally to PNG from sanitized copies (originals unchanged, nothing sent to a model):", n) +
		agent.FrameUploadedData([2]string{"docset_rendered", b.String()})), nil
}
