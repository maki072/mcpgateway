//go:build windows

package main

import (
	"fmt"
	"os"
	"time"
)

// selftest: capture and encode on this PC, print what works and how fast (for the operator and for development).
func selftest() int {
	setDPIAware()
	done := comThread()
	defer done()
	ds := displays()
	fmt.Printf("displays: %+v\n", ds)
	if len(ds) == 0 {
		return 1
	}
	for _, dx := range []bool{true, false} {
		c, err := openCapture(ds[0], dx)
		if err != nil {
			fmt.Println("capture:", err)
			continue
		}
		t := time.Now()
		got := 0
		for i := 0; i < 30; i++ {
			if _, ok, err := c.next(50); err != nil {
				fmt.Println("next:", err)
				break
			} else if ok {
				got++
			}
		}
		fmt.Printf("capture %s: %d frames of 30 in %v\n", c.kind(), got, time.Since(t))
		c.close()
	}
	g, err := newGDI(ds[0])
	if err != nil {
		fmt.Println(err)
		return 1
	}
	f, _, _ := g.next(0)
	for _, cd := range []struct {
		codec string
		hw    bool
	}{{"av1", true}, {"h264", true}, {"h264", false}} {
		fmt.Printf("%s hw=%v encoders: %v\n", cd.codec, cd.hw, listMF(cd.codec, cd.hw))
		e, err := newMF(cd.codec, cd.hw, f.w, f.h, 30, 4_000_000)
		if err != nil {
			fmt.Println("  open:", err)
			continue
		}
		t := time.Now()
		total, frames, keys := 0, 0, 0
		var first []byte
		for i := 0; i < 60; i++ {
			// move a bar so frames differ
			for y := 0; y < 40 && y < f.h; y++ {
				for x := 0; x < f.w*4; x++ {
					f.pix[y*f.w*4+x] = byte(i * 4)
				}
			}
			e.toNV12(f)
			pics, err := e.encode(i == 0)
			if err != nil {
				fmt.Println("  encode:", err)
				break
			}
			for _, p := range pics {
				frames++
				total += len(p.data)
				if first == nil {
					first = p.data
				}
				if p.key {
					keys++
				}
			}
		}
		el := time.Since(t)
		fmt.Printf("  %s: %d outputs, %d keys, %d bytes, %.1f fps\n", e.name, frames, keys, total, 60/el.Seconds())
		if len(first) > 8 {
			fmt.Printf("  first bytes: % x\n", first[:8])
		}
		if cd.codec == "h264" && len(os.Args) > 2 {
			_ = os.WriteFile(os.Args[2]+"-"+map[bool]string{true: "hw", false: "sw"}[cd.hw]+".h264", first, 0o644)
		}
		e.close()
	}
	return 0
}
