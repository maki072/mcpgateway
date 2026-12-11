package main

import (
	"image"
	"image/color"
	"path/filepath"
	"strings"
	"testing"
)

// A region taken from a downscaled picture comes back at native resolution, and its geometry maps clicks to the right screen pixel.
func TestCropShot(t *testing.T) {
	// "native" capture of a 2000x1000 screen at 100,50 (second display), a red square at screen 1100..1199 x 550..649
	full := image.NewRGBA(image.Rect(0, 0, 2000, 1000))
	for y := 500; y < 600; y++ {
		for x := 1000; x < 1100; x++ {
			full.Set(x, y, color.RGBA{255, 0, 0, 255})
		}
	}
	meta := shotMeta{Left: 100, Top: 50, Width: 2000, Height: 1000, Scale: 1, ImgW: 2000, ImgH: 1000}
	// earlier picture: 1000 px wide (scale 0.5); the square is at 500..549 there; ask for it with a 25 px margin
	prev := shotGeom{Left: 100, Top: 50, Scale: 0.5}
	r := []float64{475, 225, 100, 100}
	reg := [4]float64{prev.Left + r[0]/prev.Scale, prev.Top + r[1]/prev.Scale, r[2] / prev.Scale, r[3] / prev.Scale}
	out, g, err := cropShot(full, meta, reg, 1024)
	if err != nil {
		t.Fatal(err)
	}
	if out.Bounds().Dx() != 200 || out.Bounds().Dy() != 200 || g.Scale != 1 || g.Left != 1050 || g.Top != 500 {
		t.Fatalf("crop %v geom %+v", out.Bounds(), g)
	}
	if r, _, _, _ := out.At(100, 100).RGBA(); r>>8 != 255 {
		t.Error("square not in the middle of the zoom")
	}
	if r, _, _, _ := out.At(10, 10).RGBA(); r != 0 {
		t.Error("margin is not empty")
	}
	// a click at the square's corner in the zoomed picture lands on its screen pixel
	if sx, sy := g.Left+50/g.Scale, g.Top+50/g.Scale; sx != 1100 || sy != 550 {
		t.Errorf("click maps to %v,%v", sx, sy)
	}
	// wider than max_width: scaled down, geometry follows
	out, g, err = cropShot(full, meta, [4]float64{100, 50, 2000, 1000}, 500)
	if err != nil || out.Bounds().Dx() != 500 || out.Bounds().Dy() != 250 || g.Scale != 0.25 {
		t.Fatalf("fit: %v %+v %v", out.Bounds(), g, err)
	}
	if r, _, _, _ := out.At(262, 137).RGBA(); r>>8 != 255 {
		t.Error("square lost when scaling down")
	}
	if _, _, err := cropShot(full, meta, [4]float64{5000, 5000, 100, 100}, 1024); err == nil {
		t.Error("region outside the screen accepted")
	}
}

func TestRdArgsRegionAsString(t *testing.T) {
	var x rdArgs
	if err := decode([]byte(`{"id":"12345","region":"[10, 20, 300, 200]","screenshot":"true"}`), &x); err != nil {
		t.Fatal(err)
	}
	if len(x.Region) != 4 || x.Region[2] != 300 || !x.Screenshot {
		t.Errorf("got %+v", x)
	}
}

func TestKBFindShowsUpdated(t *testing.T) {
	kb, err := openKBStore(filepath.Join(t.TempDir(), "kb.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer kb.Close()
	if _, err := kb.write("hosts/web1/card.md", "---\ntitle: web1\nupdated: 2026-03-01\n---\nnginx frontend\n", "overwrite"); err != nil {
		t.Fatal(err)
	}
	f := &FS{kb: kb}
	s, err := f.kbFind("nginx", nil, ".", false, 5)
	if err != nil || !strings.Contains(s, "| updated 2026-03-01") {
		t.Fatalf("%v %q", err, s)
	}
}
