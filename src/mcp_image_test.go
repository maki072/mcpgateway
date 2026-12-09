package main

import "testing"

// rd screenshot must reach the client as an image block (it was dropped before v0.3.7, so input was blind).
func TestToolContentImage(t *testing.T) {
	c := toolContent("shot", map[string]any{"_image": map[string]string{"data": "QUJD", "mime": "image/jpeg"}})
	if len(c) != 2 || c[1]["type"] != "image" || c[1]["data"] != "QUJD" || c[1]["mimeType"] != "image/jpeg" {
		t.Fatalf("image block missing: %v", c)
	}
	if c := toolContent("x", map[string]any{"bytes": 3}); len(c) != 1 {
		t.Fatalf("unexpected blocks: %v", c)
	}
}
