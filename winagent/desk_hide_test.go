package main

import (
	"encoding/binary"
	"strings"
	"testing"
)

func TestHideBuild(t *testing.T) {
	js := `{"url":"https://gw.example","name":"secret","ro_keys":["k"],"rw_keys":["k"]}`
	img := append([]byte("MZ-body"), js...)
	img = binary.LittleEndian.AppendUint32(img, uint32(len(js)))
	img = append(img, deskMagic...)
	out, err := withHide(img)
	if err != nil {
		t.Fatal(err)
	}
	n := int(binary.LittleEndian.Uint32(out[len(out)-12:]))
	c, err := parseDeskConf(out[len(out)-12-n : len(out)-12])
	if err != nil || !c.Hide || c.Name != "" || c.wrap(" ", "") != "" || c.wrapHost(" ") != "" {
		t.Fatalf("%+v %v", c, err)
	}
	if !strings.HasPrefix(string(out), "MZ-body") {
		t.Fatal("body damaged")
	}
	c2, _ := parseDeskConf([]byte(js))
	if c2.Name != "secret" || c2.wrapHost(" ") != " gw.example:443" {
		t.Fatalf("%+v", c2)
	}
}
