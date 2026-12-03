package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/windows/registry"
)

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

var providerRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9.]+:`)

// isProviderPath: HKLM:\..., Cert:\..., Env:... are PowerShell drives, not files.
func isProviderPath(p string) bool {
	return providerRe.MatchString(p) && !strings.HasPrefix(strings.ToLower(p), "filesystem::")
}

func normPath(p, cwd string) string {
	p = strings.Trim(strings.TrimSpace(p), `"'`)
	if len(p) > 12 && strings.EqualFold(p[:12], "filesystem::") {
		p = p[12:]
	}
	p = strings.ReplaceAll(p, "/", `\`)
	switch {
	case filepath.IsAbs(p):
	case strings.HasPrefix(p, `\`):
		p = os.Getenv("SystemDrive") + p
	case len(p) >= 2 && p[1] == ':': // "C:file" is drive-relative: treat as rooted
		p = p[:2] + `\` + p[2:]
	default:
		p = filepath.Join(cwd, p)
	}
	return filepath.Clean(p)
}

func within(dir, p string) bool {
	dir, p = strings.ToLower(filepath.Clean(dir)), strings.ToLower(filepath.Clean(p))
	return p == dir || strings.HasPrefix(p, strings.TrimSuffix(dir, `\`)+`\`)
}

func samePath(a, b string) bool {
	return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
}

func isDriveRoot(p string) bool {
	p = filepath.Clean(p)
	return len(p) == 3 && p[1] == ':' && p[2] == '\\' || filepath.VolumeName(p) != "" && len(strings.TrimSuffix(p, `\`)) == len(filepath.VolumeName(p))
}

func (s *Server) protectedRoot(p string) bool {
	if isDriveRoot(p) {
		return true
	}
	for _, r := range s.protected {
		if samePath(r, p) {
			return true
		}
	}
	return false
}

// selfPath: the agent's own files (the scratch directory is the only writable part).
func (s *Server) selfPath(p string) bool {
	if within(s.scratch, p) && !samePath(s.scratch, p) {
		return false
	}
	if s.desk != nil { // mcpdesk runs from wherever it was downloaded: only the program file itself is off limits
		return within(s.cfg.DataDir, p) || samePath(s.exePath, p)
	}
	return within(s.cfg.DataDir, p) || within(s.exeDir, p)
}

// selfDirs: names whose mention in an opaque command (cmd, Start-Process, ...) is refused.
func (s *Server) selfDirs() []string {
	if s.desk != nil {
		return []string{s.cfg.DataDir, s.exePath}
	}
	return []string{s.cfg.DataDir, s.exeDir}
}

type plan struct {
	level int
	why   []string
	notes []string
	items []string
}

func (p *plan) raise(level int, format string, a ...any) {
	if level > p.level {
		p.level, p.why = level, nil
	}
	if level == p.level {
		p.why = append(p.why, fmt.Sprintf(format, a...))
	}
}

// planTargets looks at the files a command is about to delete, move or overwrite: it refuses protected
// locations and lists what has to be copied to the backup store first.
func (s *Server) planTargets(ts []Target) plan {
	var pl plan
	seen := map[string]bool{}
	for _, t := range ts {
		destructive := t.Op == "delete" || t.Op == "move"
		if !t.Literal {
			if destructive {
				pl.raise(lvDisruptive, "%s target %s is not a literal path, so no backup can be made", t.Op, t.Path)
			} else {
				pl.notes = append(pl.notes, "no backup: target "+t.Path+" is not a literal path")
			}
			continue
		}
		if t.Op == "registry" {
			if k := regKey(t.Path); k != "" && !seen["reg:"+strings.ToLower(k)] {
				seen["reg:"+strings.ToLower(k)] = true
				pl.items = append(pl.items, "reg:"+k)
			}
			continue
		}
		if isProviderPath(t.Path) {
			if isMachineRegistry(t.Path) {
				pl.raise(lvDisruptive, "%s on the machine registry (%s)", t.Op, t.Path)
			}
			continue
		}
		abs := normPath(t.Path, s.scratch)
		check := abs
		wild := strings.ContainsAny(abs, "*?[")
		if wild {
			i := strings.IndexAny(abs, "*?[")
			check = filepath.Dir(abs[:i] + "x")
		}
		if s.selfPath(check) {
			pl.raise(lvForbidden, "%s is part of the agent itself", abs)
			continue
		}
		if destructive {
			if s.protectedRoot(check) {
				pl.raise(lvForbidden, "%s of %s: protected location", t.Op, abs)
				continue
			}
			if within(s.winDir, check) {
				pl.raise(lvDisruptive, "%s inside %s", t.Op, s.winDir)
			}
		}
		matches := []string{abs}
		if wild {
			m, err := filepath.Glob(abs)
			if err != nil || len(m) > 2000 {
				pl.raise(lvDisruptive, "%s %s: too many or unreadable matches, no backup", t.Op, abs)
				continue
			}
			matches = m
		}
		for _, m := range matches {
			if seen[strings.ToLower(m)] {
				continue
			}
			fi, err := os.Lstat(m)
			if err != nil {
				continue // nothing there yet: nothing to lose
			}
			seen[strings.ToLower(m)] = true
			switch {
			case fi.Mode().IsRegular():
				if fi.Size() > s.cfg.BackupMaxFileMB<<20 {
					if destructive {
						pl.raise(lvDisruptive, "%s is larger than %d MiB: no backup will be made", m, s.cfg.BackupMaxFileMB)
					} else {
						pl.notes = append(pl.notes, fmt.Sprintf("no backup: %s is larger than %d MiB", m, s.cfg.BackupMaxFileMB))
					}
					continue
				}
				pl.items = append(pl.items, m)
			case fi.IsDir() && destructive:
				if t.Op == "move" {
					continue // a moved directory still exists at its new place
				}
				files, bytes := measureTree(m, s.cfg.BackupMaxTreeFiles, s.cfg.BackupMaxTreeMB<<20)
				if files < 0 {
					pl.raise(lvDisruptive, "directory %s is larger than %d files / %d MiB: no backup will be made", m, s.cfg.BackupMaxTreeFiles, s.cfg.BackupMaxTreeMB)
					continue
				}
				_ = bytes
				pl.items = append(pl.items, m)
			}
		}
	}
	return pl
}

// measureTree returns -1 when the tree exceeds the limits.
func measureTree(root string, maxFiles int, maxBytes int64) (int, int64) {
	files, bytes := 0, int64(0)
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type().IsRegular() {
			fi, err := d.Info()
			if err != nil {
				return err
			}
			files++
			bytes += fi.Size()
			if files > maxFiles || bytes > maxBytes {
				return fs.SkipAll
			}
		}
		return nil
	})
	if err != nil || files > maxFiles || bytes > maxBytes {
		return -1, 0
	}
	return files, bytes
}

// ---- backup store ----

type bEntry struct {
	Orig  string `json:"orig"`
	Reg   bool   `json:"reg,omitempty"` // registry key exported with reg.exe (Orig is the key name)
	Dir   bool   `json:"dir"`
	Files int    `json:"files"`
	Bytes int64  `json:"bytes"`
}

type manifest struct {
	ID      string   `json:"id"`
	Time    string   `json:"time"`
	Cmd     string   `json:"cmd"`
	Entries []bEntry `json:"entries"`
}

func (s *Server) backupRoot() string { return filepath.Join(s.cfg.DataDir, "backup") }

func storePath(root, orig string) string {
	vol := filepath.VolumeName(orig)
	rest := strings.TrimPrefix(orig[len(vol):], `\`)
	key := strings.TrimSuffix(vol, ":")
	if strings.HasPrefix(vol, `\\`) {
		key = filepath.Join("UNC", strings.TrimPrefix(vol, `\\`))
	}
	return filepath.Join(root, "files", key, rest)
}

func copyFile(src, dst string) (int64, error) {
	in, err := os.Open(src)
	if err != nil {
		return 0, err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return 0, err
	}
	out, err := os.Create(dst)
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(out, in)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return n, err
	}
	if fi, serr := in.Stat(); serr == nil {
		_ = os.Chtimes(dst, fi.ModTime(), fi.ModTime())
	}
	return n, nil
}

func copyTree(src, dst string) (files int, bytes int64, err error) {
	err = filepath.WalkDir(src, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		rel, _ := filepath.Rel(src, p)
		switch {
		case d.IsDir():
			return os.MkdirAll(filepath.Join(dst, rel), 0o700)
		case d.Type().IsRegular():
			n, cerr := copyFile(p, filepath.Join(dst, rel))
			files++
			bytes += n
			return cerr
		}
		return nil // links and junctions are not followed
	})
	return
}

// backup copies the items into a new backup and returns its id. Any failure aborts the command.
func (s *Server) backup(items []string, cmd string) (string, error) {
	if len(items) == 0 {
		return "", nil
	}
	id := time.Now().Format("20060102-150405") + "-" + randHex(2)
	root := filepath.Join(s.backupRoot(), id)
	m := manifest{ID: id, Time: time.Now().Format(time.RFC3339), Cmd: clip(maskSecrets(cmd), 500)}
	for _, it := range items {
		if k, ok := strings.CutPrefix(it, "reg:"); ok {
			saved, err := exportRegKey(k, filepath.Join(root, "reg", fmt.Sprintf("%d.reg", len(m.Entries))))
			if err != nil {
				_ = os.RemoveAll(root)
				return "", fmt.Errorf("backup of registry key %s failed: %v", k, err)
			}
			if saved {
				m.Entries = append(m.Entries, bEntry{Orig: k, Reg: true, Files: 1})
			}
			continue
		}
		fi, err := os.Lstat(it)
		if err != nil {
			continue
		}
		e := bEntry{Orig: it, Dir: fi.IsDir()}
		if fi.IsDir() {
			e.Files, e.Bytes, err = copyTree(it, storePath(root, it))
		} else {
			e.Files = 1
			e.Bytes, err = copyFile(it, storePath(root, it))
		}
		if err != nil {
			_ = os.RemoveAll(root)
			return "", fmt.Errorf("backup of %s failed: %v", it, err)
		}
		m.Entries = append(m.Entries, e)
	}
	if len(m.Entries) == 0 {
		return "", nil
	}
	b, _ := json.MarshalIndent(m, "", " ")
	if err := os.WriteFile(filepath.Join(root, "manifest.json"), b, 0o600); err != nil {
		return "", err
	}
	return id, nil
}

var backupIDRe = regexp.MustCompile(`^\d{8}-\d{6}-[0-9a-f]{4}$`)

func (s *Server) readManifest(id string) (*manifest, error) {
	if !backupIDRe.MatchString(id) {
		return nil, errors.New("bad backup id")
	}
	b, err := os.ReadFile(filepath.Join(s.backupRoot(), id, "manifest.json"))
	if err != nil {
		return nil, errors.New("no such backup")
	}
	var m manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

func (s *Server) listBackups(n int) string {
	ents, _ := os.ReadDir(s.backupRoot())
	var ids []string
	for _, e := range ents {
		if e.IsDir() && backupIDRe.MatchString(e.Name()) {
			ids = append(ids, e.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(ids)))
	if len(ids) > n {
		ids = ids[:n]
	}
	var sb strings.Builder
	for _, id := range ids {
		m, err := s.readManifest(id)
		if err != nil {
			continue
		}
		var files int
		var bytes int64
		for _, e := range m.Entries {
			files += e.Files
			bytes += e.Bytes
		}
		fmt.Fprintf(&sb, "%s  %d files, %d bytes  %s\n", id, files, bytes, m.Cmd)
		for _, e := range m.Entries {
			fmt.Fprintf(&sb, "    %s\n", e.Orig)
		}
	}
	if sb.Len() == 0 {
		return "no backups\n"
	}
	return sb.String()
}

// restore puts the files of a backup back. What is there now is backed up first.
func (s *Server) restore(id string) (string, error) {
	m, err := s.readManifest(id)
	if err != nil {
		return "", err
	}
	root := filepath.Join(s.backupRoot(), id)
	var current []string
	for _, e := range m.Entries {
		if e.Reg {
			current = append(current, "reg:"+e.Orig)
			continue
		}
		fi, err := os.Lstat(e.Orig)
		if err != nil {
			continue
		}
		if fi.IsDir() != e.Dir {
			return "", fmt.Errorf("%s exists and is of another kind; move it aside first", e.Orig)
		}
		if e.Dir {
			return "", fmt.Errorf("directory %s exists; move it aside first", e.Orig)
		}
		current = append(current, e.Orig)
	}
	pre, err := s.backup(current, "restore "+id)
	if err != nil {
		return "", err
	}
	var sb strings.Builder
	for i, e := range m.Entries {
		if e.Reg {
			out, rerr := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "reg.exe"), "import", filepath.Join(root, "reg", fmt.Sprintf("%d.reg", i))).CombinedOutput()
			if rerr != nil {
				return sb.String(), fmt.Errorf("restore of registry key %s failed: %v: %s", e.Orig, rerr, strings.TrimSpace(string(out)))
			}
			fmt.Fprintf(&sb, "restored registry key %s (values from the backup are written back; values added later stay)\n", e.Orig)
			continue
		}
		if e.Dir {
			_, _, err = copyTree(storePath(root, e.Orig), e.Orig)
		} else {
			_, err = copyFile(storePath(root, e.Orig), e.Orig)
		}
		if err != nil {
			return sb.String(), fmt.Errorf("restore of %s failed: %v", e.Orig, err)
		}
		fmt.Fprintf(&sb, "restored %s\n", e.Orig)
	}
	if pre != "" {
		fmt.Fprintf(&sb, "previous content saved as backup %s\n", pre)
	}
	return sb.String(), nil
}

func (s *Server) pruneBackups() {
	ents, _ := os.ReadDir(s.backupRoot())
	limit := time.Now().AddDate(0, 0, -s.cfg.BackupKeepDays).Format("20060102-150405")
	for _, e := range ents {
		if e.IsDir() && backupIDRe.MatchString(e.Name()) && e.Name() < limit {
			_ = os.RemoveAll(filepath.Join(s.backupRoot(), e.Name()))
		}
	}
}

// ---- scp (legacy protocol, single file): what the gateway's download/upload uses with scp_legacy ----

func parseSCP(cmd string) (mode byte, path string, err error) {
	rest := strings.TrimPrefix(cmd, "scp")
	for {
		rest = strings.TrimLeft(rest, " ")
		if strings.HasPrefix(rest, "-- ") {
			rest = rest[3:]
			break
		}
		if !strings.HasPrefix(rest, "-") {
			break
		}
		i := strings.IndexByte(rest, ' ')
		if i < 0 {
			return 0, "", errors.New("scp: no path")
		}
		for _, ch := range rest[1:i] {
			switch ch {
			case 'f', 't':
				mode = byte(ch)
			case 'v', 'p', 'd', 'q':
			default:
				return 0, "", fmt.Errorf("scp: option -%c is not supported (single files only)", ch)
			}
		}
		rest = rest[i+1:]
	}
	path = strings.Trim(strings.TrimSpace(rest), `"'`)
	if mode == 0 || path == "" {
		return 0, "", errors.New("scp: expected -f or -t and a path")
	}
	return mode, path, nil
}

func scpAck(r io.Reader) error {
	b := make([]byte, 1)
	if _, err := io.ReadFull(r, b); err != nil {
		return err
	}
	if b[0] != 0 {
		msg, _ := bufio.NewReader(io.LimitReader(r, 1024)).ReadString('\n')
		return errors.New("scp peer: " + strings.TrimSpace(msg))
	}
	return nil
}

func (s *Server) scpSource(ch io.ReadWriter, path string) error {
	p := normPath(path, s.scratch)
	if s.selfPath(p) {
		return errors.New("the agent's own files are off limits")
	}
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return errors.New("not a regular file")
	}
	if err := scpAck(ch); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(ch, "C0644 %d %s\n", fi.Size(), filepath.Base(p)); err != nil {
		return err
	}
	if err := scpAck(ch); err != nil {
		return err
	}
	if _, err := io.CopyN(ch, f, fi.Size()); err != nil {
		return err
	}
	if _, err := ch.Write([]byte{0}); err != nil {
		return err
	}
	return scpAck(ch)
}

// scpSink receives one file. The old file, if any, goes to the backup store before it is replaced.
func (s *Server) scpSink(ch io.ReadWriter, path, cmd string) (string, error) {
	if _, err := ch.Write([]byte{0}); err != nil {
		return "", err
	}
	br := bufio.NewReader(ch)
	var size int64
	var name string
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return "", err
		}
		if line[0] == 'T' {
			if _, err := ch.Write([]byte{0}); err != nil {
				return "", err
			}
			continue
		}
		f := strings.SplitN(strings.TrimRight(line, "\n"), " ", 3)
		if line[0] != 'C' || len(f) != 3 {
			return "", errors.New("only single files can be uploaded")
		}
		if size, err = strconv.ParseInt(f[1], 10, 64); err != nil || size < 0 {
			return "", errors.New("bad size")
		}
		name = filepath.Base(f[2])
		break
	}
	target := normPath(path, s.scratch)
	if fi, err := os.Stat(target); err == nil && fi.IsDir() {
		target = filepath.Join(target, name)
	}
	pl := s.planTargets([]Target{{Path: target, Op: "overwrite", Literal: true}})
	if pl.level == lvForbidden {
		return "", errors.New(strings.Join(pl.why, "; "))
	}
	tmp := target + ".mcpwin-" + randHex(4)
	out, err := os.Create(tmp)
	if err != nil {
		return "", err
	}
	if _, err := ch.Write([]byte{0}); err != nil {
		out.Close()
		os.Remove(tmp)
		return "", err
	}
	_, err = io.CopyN(out, br, size)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = scpAck(br)
	}
	if err != nil {
		os.Remove(tmp)
		return "", err
	}
	id, err := s.backup(pl.items, cmd)
	if err == nil {
		err = os.Rename(tmp, target)
	}
	if err != nil {
		os.Remove(tmp)
		return "", err
	}
	_, _ = ch.Write([]byte{0})
	return id, nil
}

// exportRegKey saves a registry key with reg.exe. A key that does not exist yet is not an error (saved=false).
func exportRegKey(key, file string) (saved bool, err error) {
	root, sub, _ := strings.Cut(key, `\`)
	hive := registry.LOCAL_MACHINE
	if root == "HKCU" {
		hive = registry.CURRENT_USER
	}
	k, oerr := registry.OpenKey(hive, sub, registry.READ)
	if oerr != nil {
		return false, nil // nothing there yet: nothing to lose
	}
	k.Close()
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return false, err
	}
	out, err := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "reg.exe"), "export", key, file, "/y").CombinedOutput()
	if err != nil {
		return false, fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return true, nil
}
