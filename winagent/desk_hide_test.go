package main

import (
	"encoding/binary"
	"net"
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

func TestRelayAllowed(t *testing.T) {
	for s, ok := range map[string]bool{"192.168.1.1": true, "10.2.3.4": true, "100.64.1.1": true, "169.254.1.1": true, "fd00::1": true,
		"127.0.0.1": false, "8.8.8.8": false, "::1": false, "224.0.0.1": false, "0.0.0.0": false} {
		if relayAllowed(net.ParseIP(s)) != ok {
			t.Errorf("relayAllowed(%s)", s)
		}
	}
}
