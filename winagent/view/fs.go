//go:build windows

package main

// File transfer for the operator: browse the PC's disks, download, upload (to <name>.part, renamed when complete),
// make folders, rename, delete. Every transfer is shown in the agent's window. Downloads go at a lower priority
// than the picture, so the screen stays live during a big transfer.

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"
)

type fsReq struct {
	ID   uint32 `json:"id"`
	Op   string `json:"op"` // list get put mkdir rename delete cancel
	Path string `json:"path"`
	To   string `json:"to,omitempty"`
	Size int64  `json:"size,omitempty"`
	Over bool   `json:"overwrite,omitempty"`
}

type fsEntry struct {
	Name string    `json:"name"`
	Dir  bool      `json:"dir"`
	Size int64     `json:"size"`
	Mod  time.Time `json:"mod"`
}

type upload struct {
	f       *os.File
	path    string
	part    string
	size    int64
	got     int64
	started time.Time
}

type files struct {
	s        *session
	mu       sync.Mutex
	ups      map[uint32]*upload
	cancel   map[uint32]chan struct{}
}

func newFiles(s *session) *files {
	return &files{s: s, ups: map[uint32]*upload{}, cancel: map[uint32]chan struct{}{}}
}

func (fs *files) reply(id uint32, op string, v map[string]any) {
	if v == nil {
		v = map[string]any{}
	}
	v["id"], v["op"] = id, op
	fs.s.out.hi(jsonMsg(mFS, v))
}

func (fs *files) fail(id uint32, op string, err error) {
	fs.reply(id, op, map[string]any{"error": err.Error()})
}

func cleanPath(p string) (string, error) {
	p = strings.TrimSpace(strings.ReplaceAll(p, "/", `\`))
	if p == "" || !filepath.IsAbs(p) || strings.HasPrefix(p, `\\`) {
		return "", errors.New("нужен полный путь на диске компьютера, например C:\\Users")
	}
	p = filepath.Clean(p)
	if strings.EqualFold(filepath.Base(p), "host_ed25519") { // the agent's identity: off limits for commands too
		return "", errors.New("это ключ самой программы, он недоступен")
	}
	return p, nil
}

func (fs *files) handle(p []byte) {
	var r fsReq
	if json.Unmarshal(p, &r) != nil {
		return
	}
	switch r.Op {
	case "list":
		go fs.list(r)
	case "get":
		go fs.get(r)
	case "put":
		fs.put(r)
	case "cancel":
		fs.mu.Lock()
		if c := fs.cancel[r.ID]; c != nil {
			close(c)
			delete(fs.cancel, r.ID)
		}
		if u := fs.ups[r.ID]; u != nil {
			u.f.Close()
			os.Remove(u.part)
			delete(fs.ups, r.ID)
		}
		fs.mu.Unlock()
	case "mkdir":
		p, err := cleanPath(r.Path)
		if err == nil {
			err = os.MkdirAll(p, 0o755)
		}
		if err != nil {
			fs.fail(r.ID, r.Op, err)
			return
		}
		logf("write", "оператор создал папку %s", p)
		fs.reply(r.ID, r.Op, nil)
	case "rename":
		p, err := cleanPath(r.Path)
		var to string
		if err == nil {
			to, err = cleanPath(r.To)
		}
		if err == nil {
			err = os.Rename(p, to)
		}
		if err != nil {
			fs.fail(r.ID, r.Op, err)
			return
		}
		logf("write", "оператор переименовал %s → %s", p, to)
		fs.reply(r.ID, r.Op, nil)
	case "delete":
		p, err := cleanPath(r.Path)
		if err == nil && len(p) <= 3 {
			err = errors.New("корень диска удалить нельзя")
		}
		if err == nil {
			err = os.RemoveAll(p)
		}
		if err != nil {
			fs.fail(r.ID, r.Op, err)
			return
		}
		logf("write", "оператор удалил %s", p)
		fs.reply(r.ID, r.Op, nil)
	}
}

func (fs *files) list(r fsReq) {
	if strings.TrimSpace(r.Path) == "" { // the disks
		var out []fsEntry
		mask, _ := windows.GetLogicalDrives()
		for i := 0; i < 26; i++ {
			if mask&(1<<i) != 0 {
				out = append(out, fsEntry{Name: fmt.Sprintf("%c:\\", 'A'+i), Dir: true})
			}
		}
		home, _ := os.UserHomeDir()
		fs.reply(r.ID, "list", map[string]any{"path": "", "entries": out, "home": home})
		return
	}
	p, err := cleanPath(r.Path)
	if err != nil {
		fs.fail(r.ID, "list", err)
		return
	}
	es, err := os.ReadDir(p)
	if err != nil {
		fs.fail(r.ID, "list", err)
		return
	}
	out := make([]fsEntry, 0, len(es))
	for _, e := range es {
		i, err := e.Info()
		if err != nil {
			continue
		}
		dir := e.IsDir()
		if i.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 { // junctions like "All Users": follow them
			if t, err := os.Stat(filepath.Join(p, e.Name())); err == nil {
				dir, i = t.IsDir(), t
			}
		}
		out = append(out, fsEntry{Name: e.Name(), Dir: dir, Size: i.Size(), Mod: i.ModTime()})
		if len(out) >= 5000 {
			break
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Dir != out[j].Dir {
			return out[i].Dir
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	fs.reply(r.ID, "list", map[string]any{"path": p, "entries": out})
}

func (fs *files) get(r fsReq) {
	p, err := cleanPath(r.Path)
	if err != nil {
		fs.fail(r.ID, "get", err)
		return
	}
	f, err := os.Open(p)
	if err != nil {
		fs.fail(r.ID, "get", err)
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.IsDir() {
		fs.fail(r.ID, "get", errors.New("это не файл"))
		return
	}
	stop := make(chan struct{})
	fs.mu.Lock()
	fs.cancel[r.ID] = stop
	fs.mu.Unlock()
	defer func() {
		fs.mu.Lock()
		delete(fs.cancel, r.ID)
		fs.mu.Unlock()
	}()
	fs.reply(r.ID, "get", map[string]any{"size": st.Size(), "name": filepath.Base(p)})
	logf("read", "оператор скачивает файл %s (%s)", p, sizeText(st.Size()))
	buf := make([]byte, 64<<10)
	for {
		n, err := f.Read(buf)
		if n > 0 {
			b := make([]byte, 4, 4+n)
			binary.LittleEndian.PutUint32(b, r.ID)
			b = append(b, buf[:n]...)
			select {
			case fs.s.out.bulkCh <- msg(mFSData, b):
			case <-stop:
				return
			case <-fs.s.done:
				return
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			fs.fail(r.ID, "get", err)
			return
		}
	}
	// the end marker goes through the same queue, after the data
	select {
	case fs.s.out.bulkCh <- jsonMsg(mFS, map[string]any{"id": r.ID, "op": "get", "done": true}):
	case <-fs.s.done:
	}
}

func (fs *files) put(r fsReq) {
	p, err := cleanPath(r.Path)
	if err != nil {
		fs.fail(r.ID, "put", err)
		return
	}
	if _, err := os.Stat(p); err == nil && !r.Over {
		fs.fail(r.ID, "put", errors.New("файл уже есть: "+p))
		return
	}
	if r.Size < 0 {
		fs.fail(r.ID, "put", errors.New("bad size"))
		return
	}
	// O_EXCL: a new file of our own, never a link or somebody's file that is already there
	part := fmt.Sprintf("%s.%08x.part", p, rand.Uint32())
	f, err := os.OpenFile(part, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		fs.fail(r.ID, "put", err)
		return
	}
	u := &upload{f: f, path: p, part: part, size: r.Size, started: time.Now()}
	fs.mu.Lock()
	if old := fs.ups[r.ID]; old != nil { // the same id again: the first upload is abandoned
		old.f.Close()
		os.Remove(old.part)
	}
	fs.ups[r.ID] = u
	fs.mu.Unlock()
	logf("write", "оператор передаёт файл на компьютер: %s (%s)", p, sizeText(r.Size))
	fs.reply(r.ID, "put", map[string]any{"ready": true})
	if r.Size == 0 {
		fs.finish(r.ID, u)
	}
}

func (fs *files) data(p []byte) {
	if len(p) < 4 {
		return
	}
	id := binary.LittleEndian.Uint32(p)
	fs.mu.Lock()
	u := fs.ups[id]
	fs.mu.Unlock()
	if u == nil {
		return
	}
	if _, err := u.f.Write(p[4:]); err != nil {
		u.f.Close()
		os.Remove(u.part)
		fs.mu.Lock()
		delete(fs.ups, id)
		fs.mu.Unlock()
		fs.fail(id, "put", err)
		return
	}
	u.got += int64(len(p) - 4)
	if u.got >= u.size {
		fs.finish(id, u)
	} else if u.got%(4<<20) < int64(len(p)-4) {
		fs.reply(id, "put", map[string]any{"got": u.got})
	}
}

func (fs *files) finish(id uint32, u *upload) {
	fs.mu.Lock()
	delete(fs.ups, id)
	fs.mu.Unlock()
	err := u.f.Close()
	if err == nil {
		err = os.Rename(u.part, u.path) // replaces the old file in one step
	}
	if err != nil {
		os.Remove(u.part)
		fs.fail(id, "put", err)
		return
	}
	logf("write", "файл получен: %s", u.path)
	fs.reply(id, "put", map[string]any{"done": true, "got": u.got})
}

// closeAll drops unfinished uploads when the session ends.
func (fs *files) closeAll() {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	for id, u := range fs.ups {
		u.f.Close()
		os.Remove(u.part)
		delete(fs.ups, id)
	}
	for id, c := range fs.cancel {
		close(c)
		delete(fs.cancel, id)
	}
}

func sizeText(n int64) string {
	switch {
	case n < 1<<10:
		return fmt.Sprintf("%d Б", n)
	case n < 1<<20:
		return fmt.Sprintf("%.1f КБ", float64(n)/(1<<10))
	case n < 1<<30:
		return fmt.Sprintf("%.1f МБ", float64(n)/(1<<20))
	}
	return fmt.Sprintf("%.2f ГБ", float64(n)/(1<<30))
}
