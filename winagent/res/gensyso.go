//go:build ignore

// gensyso packs res/icon-*.png into rsrc_windows_amd64.syso: a COFF object with an .rsrc section
// (RT_ICON entries + one RT_GROUP_ICON) that the Go linker puts into the exe. Run from winagent/:
//
//	go run res/gensyso.go
package main

import (
	"bytes"
	"encoding/binary"
	"image/png"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

type icon struct {
	size int
	data []byte
}

func main() {
	files, _ := filepath.Glob("res/icon-*.png")
	var icons []icon
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			log.Fatal(err)
		}
		cfg, err := png.DecodeConfig(bytes.NewReader(b))
		if err != nil {
			log.Fatal(f, err)
		}
		n, _ := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(filepath.Base(f), "icon-"), ".png"))
		if n != cfg.Width || n != cfg.Height {
			log.Fatalf("%s: %dx%d", f, cfg.Width, cfg.Height)
		}
		icons = append(icons, icon{n, b})
	}
	if len(icons) == 0 {
		log.Fatal("no res/icon-*.png (run res/icon.ps1)")
	}
	sort.Slice(icons, func(i, j int) bool { return icons[i].size > icons[j].size })

	// group icon directory
	var grp bytes.Buffer
	le := binary.LittleEndian
	w := func(b *bytes.Buffer, v any) { _ = binary.Write(b, le, v) }
	w(&grp, [3]uint16{0, 1, uint16(len(icons))})
	for i, ic := range icons {
		dim := uint8(ic.size)
		if ic.size >= 256 {
			dim = 0
		}
		w(&grp, [4]uint8{dim, dim, 0, 0})
		w(&grp, [2]uint16{1, 32})
		w(&grp, uint32(len(ic.data)))
		w(&grp, uint16(i+1))
	}

	// resource tree: root -> {RT_ICON(3), RT_GROUP_ICON(14)} -> ids -> language 0x409 -> data entry
	type leaf struct {
		typ, id int
		data    []byte
	}
	var leaves []leaf
	for i, ic := range icons {
		leaves = append(leaves, leaf{3, i + 1, ic.data})
	}
	leaves = append(leaves, leaf{14, 1, grp.Bytes()})

	const dirHdr, ent, dataEnt = 16, 8, 16
	nIcons := len(icons)
	// layout of the directory part
	rootOff := 0
	typeIconOff := rootOff + dirHdr + 2*ent
	typeGrpOff := typeIconOff + dirHdr + nIcons*ent
	langOff := typeGrpOff + dirHdr + 1*ent // one language directory per leaf
	dataEntOff := langOff + len(leaves)*(dirHdr+ent)
	dataOff := dataEntOff + len(leaves)*dataEnt

	var sec bytes.Buffer
	dir := func(nID int) { w(&sec, [2]uint32{0, 0}); w(&sec, [2]uint16{0, 0}); w(&sec, [2]uint16{0, uint16(nID)}) }
	entry := func(id uint32, off int, sub bool) {
		o := uint32(off)
		if sub {
			o |= 0x80000000
		}
		w(&sec, [2]uint32{id, o})
	}
	dir(2)
	entry(3, typeIconOff, true)
	entry(14, typeGrpOff, true)
	dir(nIcons)
	for i := 0; i < nIcons; i++ {
		entry(uint32(i+1), langOff+i*(dirHdr+ent), true)
	}
	dir(1)
	entry(1, langOff+nIcons*(dirHdr+ent), true)
	for i := range leaves {
		dir(1)
		entry(0x409, dataEntOff+i*dataEnt, false)
	}
	// data entries; OffsetToData is an RVA, fixed up by relocations
	var relocs []uint32
	off := dataOff
	var offs []int
	for _, l := range leaves {
		offs = append(offs, off)
		off += (len(l.data) + 7) &^ 7
	}
	for i, l := range leaves {
		relocs = append(relocs, uint32(sec.Len()))
		w(&sec, [4]uint32{uint32(offs[i]), uint32(len(l.data)), 0, 0})
	}
	if sec.Len() != dataOff {
		log.Fatalf("layout: %d != %d", sec.Len(), dataOff)
	}
	for _, l := range leaves {
		sec.Write(l.data)
		for sec.Len()%8 != 0 {
			sec.WriteByte(0)
		}
	}

	// COFF: header, one section header, raw data, relocations, symbol table, string table
	var out bytes.Buffer
	const hdr, shdr = 20, 40
	rawOff := hdr + shdr
	relOff := rawOff + sec.Len()
	symOff := relOff + len(relocs)*10
	w(&out, uint16(0x8664))
	w(&out, uint16(1))
	w(&out, uint32(0))
	w(&out, uint32(symOff))
	w(&out, uint32(1))
	w(&out, uint16(0))
	w(&out, uint16(0))
	out.WriteString(".rsrc\x00\x00\x00")
	w(&out, [6]uint32{0, 0, uint32(sec.Len()), uint32(rawOff), uint32(relOff), 0})
	w(&out, [2]uint16{uint16(len(relocs)), 0})
	w(&out, uint32(0x40000040)) // initialized data, readable
	out.Write(sec.Bytes())
	for _, r := range relocs {
		w(&out, r)
		w(&out, uint32(0))   // symbol 0: the section
		w(&out, uint16(0x3)) // IMAGE_REL_AMD64_ADDR32NB
	}
	out.WriteString(".rsrc\x00\x00\x00")
	w(&out, uint32(0))
	w(&out, int16(1))
	w(&out, uint16(0))
	w(&out, [2]uint8{3, 0}) // static, no aux
	w(&out, uint32(4))      // empty string table
	if err := os.WriteFile("rsrc_windows_amd64.syso", out.Bytes(), 0o644); err != nil {
		log.Fatal(err)
	}
	log.Printf("rsrc_windows_amd64.syso: %d icons, %d bytes", len(icons), out.Len())
}
