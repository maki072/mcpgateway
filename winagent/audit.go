package main

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

const auditMax = 20 << 20

type Audit struct {
	mu   sync.Mutex
	path string
	hook func(map[string]any) // mcpdesk: shows events in the console window
}

var secretRe = regexp.MustCompile(`(?i)((?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key)\w*["']?\s*[=:]\s*|-(?:password|credential|asplaintext)\s+)("[^"]*"|'[^']*'|\S+)`)

func maskSecrets(s string) string { return secretRe.ReplaceAllString(s, "${1}***") }

func (a *Audit) log(m map[string]any) {
	m["ts"] = time.Now().UTC().Format(time.RFC3339)
	for _, k := range []string{"cmd", "reason", "backup_note"} {
		if s, ok := m[k].(string); ok {
			m[k] = clip(maskSecrets(s), 2000)
		}
	}
	b, err := json.Marshal(m)
	if err != nil {
		return
	}
	if a.hook != nil {
		a.hook(m)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if st, err := os.Stat(a.path); err == nil && st.Size() > auditMax {
		_ = os.Remove(a.path + ".3")
		_ = os.Rename(a.path+".2", a.path+".3")
		_ = os.Rename(a.path+".1", a.path+".2")
		_ = os.Rename(a.path, a.path+".1")
	}
	f, err := os.OpenFile(a.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_, _ = f.Write(append(b, '\n'))
	_ = f.Close()
}

// tail returns the last n audit lines.
func (a *Audit) tail(n int) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	b, err := os.ReadFile(a.path)
	if err != nil {
		return ""
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n") + "\n"
}
