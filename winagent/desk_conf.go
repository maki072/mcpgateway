package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	deskSvcName  = "mcp016desk"
	deskMagic    = "MCPDESK1"
	deskMaxTrail = 64 << 10
)

// DeskConf says which gateway the agent belongs to. The gateway appends it to the binary it serves
// (JSON, 4-byte little-endian length, "MCPDESK1"); a signed build can carry it in -ldflags "-X main.deskEmbedded=<base64 JSON>".
type DeskConf struct {
	URL    string   `json:"url"`     // https://gateway[:port]
	Name   string   `json:"name"`    // shown to the user, e.g. "мсп016"
	ROKeys []string `json:"ro_keys"` // gateway keys (authorized_keys lines)
	RWKeys []string `json:"rw_keys"`
	TLSPin []string `json:"tls_pin"` // optional: hex SHA-256 of an accepted certificate public key (any in the chain)
	Hide   bool     `json:"hide"`    // quiet build: never show the server name or address to the user

	host, port string // from URL
	tls        bool
}

var deskEmbedded string

func parseDeskConf(b []byte) (*DeskConf, error) {
	c := &DeskConf{}
	if err := json.Unmarshal(b, c); err != nil {
		return nil, err
	}
	badURL := errors.New("bad gateway url")
	if !c.Hide {
		badURL = fmt.Errorf("bad gateway url %q", c.URL)
	}
	u, err := url.Parse(c.URL)
	if err != nil || u.Host == "" {
		return nil, badURL
	}
	c.host, c.port = u.Hostname(), u.Port()
	switch u.Scheme {
	case "https":
		c.tls = true
		if c.port == "" {
			c.port = "443"
		}
	case "http": // test setups only: never over the network
		ip := net.ParseIP(c.host)
		if c.host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return nil, errors.New("plain http is accepted for localhost only")
		}
		if c.port == "" {
			c.port = "80"
		}
	default:
		return nil, badURL
	}
	if c.Hide {
		c.Name = ""
	} else if c.Name == "" {
		c.Name = c.host
	}
	if len(c.ROKeys)+len(c.RWKeys) == 0 {
		return nil, errors.New("no gateway keys")
	}
	for i, p := range c.TLSPin {
		c.TLSPin[i] = strings.ToLower(strings.ReplaceAll(p, ":", ""))
	}
	return c, nil
}

// readTrailer returns the configuration appended to an executable, or nil.
func readTrailer(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if st.Size() < 12 {
		return nil, nil
	}
	tail := make([]byte, 12)
	if _, err := f.ReadAt(tail, st.Size()-12); err != nil {
		return nil, err
	}
	if string(tail[4:]) != deskMagic {
		return nil, nil
	}
	n := int64(binary.LittleEndian.Uint32(tail[:4]))
	if n <= 0 || n > deskMaxTrail || n > st.Size()-12 {
		return nil, errors.New("damaged configuration block")
	}
	b := make([]byte, n)
	if _, err := f.ReadAt(b, st.Size()-12-n); err != nil {
		return nil, err
	}
	return b, nil
}

func readDeskConf(exe string) (*DeskConf, error) {
	b, err := readTrailer(exe)
	if err != nil {
		return nil, err
	}
	if b == nil && deskEmbedded != "" {
		if b, err = base64.StdEncoding.DecodeString(deskEmbedded); err != nil {
			return nil, err
		}
	}
	if b == nil {
		return nil, nil
	}
	return parseDeskConf(b)
}

// wrap returns pre+name+post, or "" when the server name is hidden.
func (c *DeskConf) wrap(pre, post string) string {
	if c.Name == "" {
		return ""
	}
	return pre + c.Name + post
}

// wrapHost returns pre+host:port, or "" in a quiet build.
func (c *DeskConf) wrapHost(pre string) string {
	if c.Hide {
		return ""
	}
	return pre + net.JoinHostPort(c.host, c.port)
}

// sameGateway: an update must belong to the same gateway with the same keys.
func (c *DeskConf) sameGateway(o *DeskConf) bool {
	return c.URL == o.URL && strings.Join(c.ROKeys, "\n") == strings.Join(o.ROKeys, "\n") && strings.Join(c.RWKeys, "\n") == strings.Join(o.RWKeys, "\n")
}

// ---- data directory and machine id ----

func userDataDir() string {
	d := os.Getenv("LOCALAPPDATA")
	if d == "" {
		d = filepath.Join(os.Getenv("USERPROFILE"), "AppData", "Local")
	}
	return filepath.Join(d, "mcpdesk")
}

func serviceDataDir() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, "mcpdesk")
}

var procGetSystemFirmwareTable = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetSystemFirmwareTable")

// smbiosUUID reads the system UUID (SMBIOS type 1).
func smbiosUUID() string {
	const rsmb = 'R'<<24 | 'S'<<16 | 'M'<<8 | 'B'
	n, _, _ := procGetSystemFirmwareTable.Call(rsmb, 0, 0, 0)
	if n == 0 || n > 1<<20 {
		return ""
	}
	buf := make([]byte, n)
	r, _, _ := procGetSystemFirmwareTable.Call(rsmb, 0, uintptr(unsafe.Pointer(&buf[0])), n)
	if r == 0 || r > n || len(buf) < 8 {
		return ""
	}
	data := buf[8:]
	for i := 0; i+4 <= len(data); {
		typ, ln := data[i], int(data[i+1])
		if ln < 4 || i+ln > len(data) {
			return ""
		}
		if typ == 1 && ln >= 0x19 {
			u := data[i+8 : i+24]
			if bytes.Count(u, []byte{0}) == 16 || bytes.Count(u, []byte{0xFF}) == 16 {
				return ""
			}
			return hex.EncodeToString(u)
		}
		if typ == 127 {
			return ""
		}
		j := i + ln // skip the string table: ends with two zero bytes
		for j+1 < len(data) && !(data[j] == 0 && data[j+1] == 0) {
			j++
		}
		i = j + 2
	}
	return ""
}

func machineGUID() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return ""
	}
	defer k.Close()
	v, _, _ := k.GetStringValue("MachineGuid")
	return v
}

// candidateID derives a 5-digit id from the hardware. The gateway has the last word (collisions, clones).
func candidateID() int {
	h := sha256.Sum256([]byte("mcpdesk-id\x00" + machineGUID() + "\x00" + smbiosUUID()))
	return int(binary.BigEndian.Uint64(h[:8])%90000) + 10000
}

func formatID(id int) string {
	if id <= 0 {
		return "— —"
	}
	s := fmt.Sprintf("%05d", id)
	return s[:2] + " " + s[2:]
}

func readSmall(p string) string {
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, 4096))
	return strings.TrimSpace(string(b))
}

// trailerOf returns the configuration block of a program image in memory.
func trailerOf(b []byte) ([]byte, error) {
	if len(b) < 12 || string(b[len(b)-8:]) != deskMagic {
		return nil, errors.New("no configuration block")
	}
	n := int(binary.LittleEndian.Uint32(b[len(b)-12 : len(b)-8]))
	if n <= 0 || n > deskMaxTrail || n > len(b)-12 {
		return nil, errors.New("damaged configuration block")
	}
	return b[len(b)-12-n : len(b)-12], nil
}

// withHide returns the program image with its configuration block rewritten to carry "hide": true.
func withHide(b []byte) ([]byte, error) {
	old, err := trailerOf(b)
	if err != nil {
		return nil, err
	}
	n := len(old)
	m := map[string]any{}
	if err := json.Unmarshal(old, &m); err != nil {
		return nil, err
	}
	m["hide"] = true
	js, _ := json.Marshal(m)
	out := append([]byte{}, b[:len(b)-12-n]...)
	out = append(out, js...)
	out = binary.LittleEndian.AppendUint32(out, uint32(len(js)))
	return append(out, deskMagic...), nil
}
