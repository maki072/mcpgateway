package main

import (
	"context"
	"io"
	"strings"
	"testing"
)

// A device with a pager that echoes what is typed, as a switch CLI does.
func TestDevShell(t *testing.T) {
	r, w := io.Pipe()
	s := &devShell{in: w}
	go func() {
		b := make([]byte, 64)
		for {
			n, err := r.Read(b)
			if err != nil {
				return
			}
			switch in := string(b[:n]); in {
			case "show ip arp\r":
				io.WriteString(s, "show ip arp\r\nline1\r\n --More-- ")
			case " ":
				io.WriteString(s, "\b\b\b\b\b\b\b\b\b\b          \rline2\r\n\x1b[KRouter#")
			}
		}
	}()
	out, prompt, note, err := s.run(context.Background(), "show ip arp", nil)
	if err != nil || note != "" || prompt != "Router#" || out != "line1\nline2" || strings.Contains(out, "More") {
		t.Errorf("out=%q prompt=%q note=%q err=%v", out, prompt, note, err)
	}
}
