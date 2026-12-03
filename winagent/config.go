package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"
)

type Config struct {
	Listen             string   `json:"listen"`     // address the agent listens on, e.g. ":2222"
	AllowFrom          []string `json:"allow_from"` // gateway addresses (IP or CIDR); everything else is dropped before SSH starts
	ROKeys             []string `json:"ro_keys"`    // authorized_keys lines of the gateway read-only key
	RWKeys             []string `json:"rw_keys"`    // authorized_keys lines of the gateway read-write key
	DataDir            string   `json:"data_dir"`
	PowerShell         string   `json:"powershell"`
	MaxRuntimeSec      int      `json:"max_runtime_sec"`
	MaxSessions        int      `json:"max_sessions"`
	BackupKeepDays     int      `json:"backup_keep_days"`
	BackupMaxFileMB    int64    `json:"backup_max_file_mb"`
	BackupMaxTreeMB    int64    `json:"backup_max_tree_mb"`
	BackupMaxTreeFiles int      `json:"backup_max_tree_files"`
	ProtectedPaths     []string `json:"protected_paths"`   // extra directories that can never be deleted or moved
	ROExtraCommands    []string `json:"ro_extra_commands"` // extra commands allowed with the read-only key
	MinShutdownDelay   int      `json:"min_shutdown_delay_sec"`

	nets   []*net.IPNet
	ro, rw map[string]string // marshaled public key -> fingerprint
	extra  map[string]bool
}

func defaultDataDir() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, "mcpwin")
}

func parseNets(list []string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, s := range list {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if !strings.Contains(s, "/") {
			if strings.Contains(s, ":") {
				s += "/128"
			} else {
				s += "/32"
			}
		}
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			return nil, fmt.Errorf("allow_from %q: %v", s, err)
		}
		out = append(out, n)
	}
	return out, nil
}

func parseKeys(lines []string) (map[string]string, error) {
	m := map[string]string{}
	for _, l := range lines {
		k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(l))
		if err != nil {
			return nil, fmt.Errorf("bad public key %q: %v", clip(l, 40), err)
		}
		m[string(k.Marshal())] = ssh.FingerprintSHA256(k)
	}
	return m, nil
}

func loadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c := &Config{}
	if err := json.Unmarshal(b, c); err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	if c.DataDir == "" {
		c.DataDir = filepath.Dir(path)
	}
	if err := c.finish(true); err != nil {
		return nil, err
	}
	return c, nil
}

// finish fills in defaults and parses the keys. withNet: the agent listens itself (mcpwin), so allow_from is required.
func (c *Config) finish(withNet bool) (err error) {
	if c.Listen == "" {
		c.Listen = ":2222"
	}
	if c.PowerShell == "" {
		c.PowerShell = filepath.Join(os.Getenv("SystemRoot"), `System32\WindowsPowerShell\v1.0\powershell.exe`)
	}
	def := func(p *int, v int) {
		if *p <= 0 {
			*p = v
		}
	}
	def(&c.MaxRuntimeSec, 900)
	def(&c.MaxSessions, 8)
	def(&c.BackupKeepDays, 30)
	def(&c.BackupMaxTreeFiles, 5000)
	def(&c.MinShutdownDelay, 30)
	if c.BackupMaxFileMB <= 0 {
		c.BackupMaxFileMB = 256
	}
	if c.BackupMaxTreeMB <= 0 {
		c.BackupMaxTreeMB = 512
	}
	if c.nets, err = parseNets(c.AllowFrom); err != nil {
		return err
	}
	if withNet && len(c.nets) == 0 {
		return errors.New("allow_from is empty: list the gateway address")
	}
	if c.ro, err = parseKeys(c.ROKeys); err != nil {
		return err
	}
	if c.rw, err = parseKeys(c.RWKeys); err != nil {
		return err
	}
	if len(c.ro)+len(c.rw) == 0 {
		return errors.New("no ro_keys or rw_keys configured")
	}
	for k := range c.ro {
		if _, dup := c.rw[k]; dup {
			return errors.New("the same key is listed in ro_keys and rw_keys")
		}
	}
	c.extra = map[string]bool{}
	for _, x := range c.ROExtraCommands {
		c.extra[strings.ToLower(strings.TrimSpace(x))] = true
	}
	return nil
}

func (c *Config) allowed(ip net.IP) bool {
	for _, n := range c.nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func hostKeyPath(dataDir string) string { return filepath.Join(dataDir, "host_ed25519") }

// loadHostKey reads the host key, creating it on first use.
func loadHostKey(dataDir string) (ssh.Signer, error) {
	p := hostKeyPath(dataDir)
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		_, priv, gerr := ed25519.GenerateKey(rand.Reader)
		if gerr != nil {
			return nil, gerr
		}
		blk, merr := ssh.MarshalPrivateKey(priv, "mcpwin host key")
		if merr != nil {
			return nil, merr
		}
		b = pem.EncodeToMemory(blk)
		if err = os.WriteFile(p, b, 0o600); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	return ssh.ParsePrivateKey(b)
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "…"
}
