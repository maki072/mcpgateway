package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/jpeg"
	"math"
	"os"
	"path"
	"strings"
	"time"
)

// Default picture width: about 0.8k tokens for a 16:9 screen instead of ~1.9k at 1600, and Windows UI is still legible.
// For small text, zoom in with region instead of taking the whole screen larger.
const shotDefaultWidth = 1024

// rdShot takes a screenshot (or, with x.Region, a zoomed part of the last one), remembers its geometry
// for rd input and puts the picture into lf["_image"].
func (a *App) rdShot(ctx context.Context, id int, x rdArgs, lf map[string]any) (string, error) {
	mw := x.MaxWidth
	if mw == 0 {
		mw = shotDefaultWidth
	}
	if mw < 200 || mw > 4000 {
		mw = shotDefaultWidth
	}
	q := x.Quality
	if q < 20 || q > 95 {
		q = 70
	}
	disp := x.Display
	var reg [4]float64 // wanted area in screen pixels: x, y, w, h
	zoom := x.Region != nil
	if zoom {
		r := x.Region
		if len(r) != 4 || r[2] < 4 || r[3] < 4 {
			return "", errors.New("region: [x,y,w,h] in the last screenshot's pixels, w and h at least 4")
		}
		a.desk.mu.Lock()
		g, ok := a.desk.shots[id]
		a.desk.mu.Unlock()
		if !ok || time.Since(g.At) > time.Hour {
			return "", errors.New("region needs a recent screenshot: its x,y,w,h are in that picture's pixels")
		}
		disp = g.Display
		reg = [4]float64{g.Left + r[0]/g.Scale, g.Top + r[1]/g.Scale, r[2] / g.Scale, r[3] / g.Scale}
	}
	agentW, agentQ := mw, q
	if zoom { // native resolution from the agent, the gateway cuts the part out
		agentW, agentQ = 4000, 90
	}
	b, se, code, err := a.deskCall(ctx, id, false, fmt.Sprintf("mcpwin screenshot %d %d %d", disp, agentW, agentQ), nil, "", false, 90*time.Second)
	if err != nil {
		return "", err
	}
	if code != 0 || len(b) < 8 {
		return "", errors.New("screenshot failed: " + clip(se, 400))
	}
	n := int(binary.BigEndian.Uint32(b))
	if n <= 0 || n > len(b)-4 {
		return "", errors.New("screenshot: bad answer from the agent")
	}
	var meta shotMeta
	if err := json.Unmarshal(b[4:4+n], &meta); err != nil || meta.Scale <= 0 {
		return "", errors.New("screenshot: bad header")
	}
	img := b[4+n:]
	geom := shotGeom{Left: float64(meta.Left), Top: float64(meta.Top), Scale: meta.Scale, W: meta.ImgW, H: meta.ImgH, Display: disp}
	if zoom {
		full, err := jpeg.Decode(bytes.NewReader(img))
		if err != nil {
			return "", errors.New("screenshot: cannot decode the picture: " + err.Error())
		}
		part, g, err := cropShot(full, meta, reg, mw)
		if err != nil {
			return "", err
		}
		var jb bytes.Buffer
		if err := jpeg.Encode(&jb, part, &jpeg.Options{Quality: q}); err != nil {
			return "", err
		}
		img, geom = jb.Bytes(), g
		geom.Display = disp
	}
	geom.At = time.Now()
	a.desk.mu.Lock()
	a.desk.shots[id] = geom
	a.desk.mu.Unlock()
	saved := ""
	rel := fmt.Sprintf("desk/pc-%05d-%s.jpg", id, time.Now().Format("20060102-150405.000"))
	if p, err := a.fsys.tmpLocalPath(rel); err == nil {
		_ = os.MkdirAll(path.Dir(p), 0o750)
		if os.WriteFile(p, img, 0o640) == nil {
			saved = " saved as tmp:" + rel
		}
	}
	lf["bytes"] = len(img)
	if zoom {
		lf["region"] = fmt.Sprint(x.Region)
	}
	lf["_image"] = map[string]string{"data": base64.StdEncoding.EncodeToString(img), "mime": "image/jpeg"}
	head := fmt.Sprintf("pc-%05d screen %dx%d at %d,%d, image %dx%d (scale %.3f).", id, meta.Width, meta.Height, meta.Left, meta.Top, geom.W, geom.H, geom.Scale)
	if zoom {
		head = fmt.Sprintf("pc-%05d zoom: screen area %.0fx%.0f at %.0f,%.0f, image %dx%d (scale %.3f).", id,
			float64(geom.W)/geom.Scale, float64(geom.H)/geom.Scale, geom.Left, geom.Top, geom.W, geom.H, geom.Scale)
	}
	return fmt.Sprintf("%s%s\nrd input takes x,y in this image's pixels (converted to screen pixels); screen_coords=true for raw screen pixels. region=[x,y,w,h] in this image zooms in.\ndisplays:\n%s",
		head, saved, strings.TrimSpace(meta.Screens)), nil
}

// cropShot cuts reg (screen pixels) out of a picture described by meta and fits it into maxW.
func cropShot(full image.Image, meta shotMeta, reg [4]float64, maxW int) (image.Image, shotGeom, error) {
	fb := full.Bounds()
	clampI := func(v float64, hi int) int { return int(math.Max(0, math.Min(float64(hi), math.Round(v)))) }
	x0 := clampI((reg[0]-float64(meta.Left))*meta.Scale, fb.Dx())
	y0 := clampI((reg[1]-float64(meta.Top))*meta.Scale, fb.Dy())
	x1 := clampI((reg[0]+reg[2]-float64(meta.Left))*meta.Scale, fb.Dx())
	y1 := clampI((reg[1]+reg[3]-float64(meta.Top))*meta.Scale, fb.Dy())
	cw, ch := x1-x0, y1-y0
	if cw < 4 || ch < 4 {
		return nil, shotGeom{}, errors.New("region is outside the screen")
	}
	ow, oh := cw, ch
	if cw > maxW {
		ow, oh = maxW, int(math.Max(1, math.Round(float64(ch)*float64(maxW)/float64(cw))))
	}
	out := boxScale(full, fb.Min.X+x0, fb.Min.Y+y0, cw, ch, ow, oh)
	s := meta.Scale * float64(ow) / float64(cw)
	return out, shotGeom{Left: float64(meta.Left) + float64(x0)/meta.Scale, Top: float64(meta.Top) + float64(y0)/meta.Scale,
		Scale: s, W: ow, H: oh}, nil
}

// boxScale copies the w×h area at (sx,sy) into an ow×oh picture, averaging the source pixels under each output pixel.
func boxScale(src image.Image, sx, sy, w, h, ow, oh int) *image.RGBA {
	out := image.NewRGBA(image.Rect(0, 0, ow, oh))
	for oy := 0; oy < oh; oy++ {
		ya, yb := sy+oy*h/oh, sy+(oy+1)*h/oh
		if yb == ya {
			yb = ya + 1
		}
		for ox := 0; ox < ow; ox++ {
			xa, xb := sx+ox*w/ow, sx+(ox+1)*w/ow
			if xb == xa {
				xb = xa + 1
			}
			var r, g, b, n uint64
			for y := ya; y < yb; y++ {
				for x := xa; x < xb; x++ {
					cr, cg, cb, _ := src.At(x, y).RGBA()
					r, g, b, n = r+uint64(cr), g+uint64(cg), b+uint64(cb), n+1
				}
			}
			i := out.PixOffset(ox, oy)
			out.Pix[i], out.Pix[i+1], out.Pix[i+2], out.Pix[i+3] = uint8(r/n>>8), uint8(g/n>>8), uint8(b/n>>8), 255
		}
	}
	return out
}
