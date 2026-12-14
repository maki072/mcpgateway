package main

// Console window of mcpdesk: colours (VT sequences), clickable buttons (console mouse input), hotkeys that work in any
// keyboard layout (virtual key codes), and a few screens: consent, main, diagnostics, confirmations, service.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	procReadConsoleInputW = kernel32.NewProc("ReadConsoleInputW")
	procSetConsoleTitleW  = kernel32.NewProc("SetConsoleTitleW")
)

// ---- colours ----

const (
	reset   = "\x1b[0m"
	bold    = "\x1b[1m"
	dim     = "\x1b[2m"
	under   = "\x1b[4m"
	cWhite  = "\x1b[38;2;240;246;252m"
	cGray   = "\x1b[38;2;139;148;158m"
	cDim    = "\x1b[38;2;110;118;129m"
	cGreen  = "\x1b[38;2;63;185;80m"
	cYellow = "\x1b[38;2;210;153;34m"
	cRed    = "\x1b[38;2;248;81;73m"
	cBlue   = "\x1b[38;2;88;166;255m"
	cCyan   = "\x1b[38;2;86;212;221m"
	cViolet = "\x1b[38;2;188;140;255m"
	bgTitle = "\x1b[48;2;31;111;235m"
	bgBtn   = "\x1b[48;2;48;54;61m"
	bgHover = "\x1b[48;2;31;111;235m"
	bgWarn  = "\x1b[48;2;158;106;3m"
	bgBad   = "\x1b[48;2;142;26;26m"
)

var ansiRe = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)

func vis(s string) int { return utf8.RuneCountInString(ansiRe.ReplaceAllString(s, "")) }

func padR(s string, w int) string {
	if n := vis(s); n < w {
		return s + strings.Repeat(" ", w-n)
	}
	return s
}

func cut(s string, w int) string {
	r := []rune(s)
	if len(r) <= w {
		return s
	}
	if w <= 1 {
		return string(r[:w])
	}
	return string(r[:w-1]) + "…"
}

var bigDigits = [10][3]string{
	{"█▀█", "█ █", "▀▀▀"}, {"▀█ ", " █ ", "▀▀▀"}, {"▀▀█", "█▀▀", "▀▀▀"}, {"▀▀█", " ▀█", "▀▀▀"}, {"█ █", "▀▀█", "  ▀"},
	{"█▀▀", "▀▀█", "▀▀▀"}, {"█▀▀", "█▀█", "▀▀▀"}, {"▀▀█", "  █", "  ▀"}, {"█▀█", "█▀█", "▀▀▀"}, {"█▀█", "▀▀█", "▀▀▀"},
}

func bigID(id int) [3]string {
	var rows [3]string
	if id <= 0 {
		for i := range rows {
			rows[i] = strings.Repeat(" ", 21)
		}
		rows[1] = "  получаем номер…    "
		return rows
	}
	s := fmt.Sprintf("%05d", id)
	for r := 0; r < 3; r++ {
		var b strings.Builder
		for i, ch := range s {
			if i == 2 {
				b.WriteString("  ")
			}
			if i > 0 {
				b.WriteString(" ")
			}
			b.WriteString(bigDigits[ch-'0'][r])
		}
		rows[r] = b.String()
	}
	return rows
}

// ---- console input ----

type inputRecord struct {
	Type uint16
	_    uint16
	Ev   [16]byte
}

type uiEvent struct {
	key    uint16 // virtual key (key down only)
	ch     rune   // the character typed, if any
	ctrl   bool
	click  bool
	move   bool
	wheel  int
	x, y   int
	resize bool
}

type button struct {
	label string
	key   uint16
	y, x0 int
	x1    int
	act   func()
	style string // "", "primary", "danger"
}

type consoleUI struct {
	d              *Desk
	in, out        windows.Handle
	inMode, outMod uint32
	outCP          uint32
	events         chan uiEvent
	mu             sync.Mutex
	buttons        []button
	hover          int
	mouseX, mouseY int
	screen         string // main diag confirm-exit confirm-service confirm-unservice
	flash          string
	flashUntil     time.Time
	quit           bool
	logScroll      int
	svc            bool // the Windows service holds the link; this window shows its state and passes requests
	svcAsked       time.Time
	chatIn         []rune      // what the user is typing in the chat
	chatSeen       int         // operator messages already shown (service mode)
	svcQ           chan string // requests to the service, written one by one
}

func newConsoleUI(d *Desk) (*consoleUI, error) {
	in, err := windows.GetStdHandle(windows.STD_INPUT_HANDLE)
	if err != nil {
		return nil, err
	}
	out, err := windows.GetStdHandle(windows.STD_OUTPUT_HANDLE)
	if err != nil {
		return nil, err
	}
	u := &consoleUI{d: d, in: in, out: out, events: make(chan uiEvent, 64), hover: -1, screen: "main", chatSeen: -1, svcQ: make(chan string, 32)}
	go u.svcWriter()
	if err := windows.GetConsoleMode(in, &u.inMode); err != nil {
		return nil, errors.New("no console window: start the program by double-clicking it")
	}
	_ = windows.GetConsoleMode(out, &u.outMod)
	u.outCP, _ = windows.GetConsoleOutputCP()
	_ = windows.SetConsoleOutputCP(65001)
	// mouse on, quick edit off (a click would otherwise freeze the program), no line input, no Ctrl+C signal
	_ = windows.SetConsoleMode(in, 0x0080|0x0008|0x0010)
	_ = windows.SetConsoleMode(out, 0x0001|0x0004|0x0008)
	title, _ := windows.UTF16PtrFromString("Удалённая помощь"+d.conf.wrap(" — ", ""))
	procSetConsoleTitleW.Call(uintptr(unsafe.Pointer(title)))
	u.write("\x1b[?1049h\x1b[?25l\x1b[2J")
	go u.readInput()
	return u, nil
}

func (u *consoleUI) close() {
	u.write(reset + "\x1b[2J\x1b[?25h\x1b[?1049l")
	_ = windows.SetConsoleMode(u.in, u.inMode)
	_ = windows.SetConsoleMode(u.out, u.outMod)
	if u.outCP != 0 {
		_ = windows.SetConsoleOutputCP(u.outCP)
	}
}

func (u *consoleUI) write(s string) {
	var n uint32
	b := []byte(s)
	for len(b) > 0 {
		if err := windows.WriteFile(u.out, b, &n, nil); err != nil || n == 0 {
			return
		}
		b = b[n:]
	}
}

func (u *consoleUI) size() (w, h, top int) {
	var info windows.ConsoleScreenBufferInfo
	if err := windows.GetConsoleScreenBufferInfo(u.out, &info); err != nil {
		return 80, 25, 0
	}
	return int(info.Window.Right-info.Window.Left) + 1, int(info.Window.Bottom-info.Window.Top) + 1, int(info.Window.Top)
}

func (u *consoleUI) readInput() {
	recs := make([]inputRecord, 32)
	for {
		var n uint32
		r, _, _ := procReadConsoleInputW.Call(uintptr(u.in), uintptr(unsafe.Pointer(&recs[0])), uintptr(len(recs)), uintptr(unsafe.Pointer(&n)))
		if r == 0 {
			time.Sleep(200 * time.Millisecond)
			continue
		}
		for _, rec := range recs[:n] {
			switch rec.Type {
			case 1: // KEY_EVENT
				down := *(*int32)(unsafe.Pointer(&rec.Ev[0]))
				vk := *(*uint16)(unsafe.Pointer(&rec.Ev[6]))
				ctl := *(*uint32)(unsafe.Pointer(&rec.Ev[12]))
				chr := *(*uint16)(unsafe.Pointer(&rec.Ev[10]))
				if down != 0 {
					u.events <- uiEvent{key: vk, ch: rune(chr), ctrl: ctl&(0x0008|0x0004) != 0}
				}
			case 2: // MOUSE_EVENT
				x := int(*(*int16)(unsafe.Pointer(&rec.Ev[0])))
				y := int(*(*int16)(unsafe.Pointer(&rec.Ev[2])))
				btn := *(*uint32)(unsafe.Pointer(&rec.Ev[4]))
				flags := *(*uint32)(unsafe.Pointer(&rec.Ev[12]))
				_, _, top := u.size()
				e := uiEvent{x: x, y: y - top}
				switch {
				case flags == 0 && btn&1 != 0:
					e.click = true
				case flags&0x1 != 0:
					e.move = true
				case flags&0x4 != 0: // wheel
					if int32(btn) > 0 {
						e.wheel = 1
					} else {
						e.wheel = -1
					}
				default:
					continue
				}
				u.events <- e
			case 4: // WINDOW_BUFFER_SIZE_EVENT
				u.events <- uiEvent{resize: true}
			}
		}
	}
}

func (u *consoleUI) setFlash(s string) {
	u.flash, u.flashUntil = s, time.Now().Add(4*time.Second)
}

// ---- drawing ----

type frame struct {
	w       int
	lines   []string
	buttons []button
	left    int
}

func (f *frame) add(s string) { f.lines = append(f.lines, s) }

func (f *frame) rule(title string) {
	t := ""
	if title != "" {
		t = " " + title + " "
	}
	f.add(cDim + "  ─" + reset + cGray + bold + t + reset + cDim + strings.Repeat("─", max(0, f.w-4-vis(t))) + reset)
}

func (f *frame) kv(k, v string) {
	f.add("  " + cGray + padR(k, 12) + reset + v)
}

// buttonsRow lays out buttons on one line (wrapping when narrow) and records their screen positions.
func (f *frame) buttonsRow(bs []button, hover int, base int) {
	x := 2
	line := "  "
	for i, b := range bs {
		key := ""
		switch {
		case b.key == 0x1B:
			key = "Esc"
		case b.key == 0x0D:
			key = "Enter"
		case b.key >= 0x70 && b.key <= 0x7B:
			key = fmt.Sprintf("F%d", b.key-0x6F)
		case b.key != 0:
			key = string(rune(b.key))
		}
		bg := bgBtn
		if b.style == "primary" {
			bg = "\x1b[48;2;35;134;54m"
		}
		if b.style == "danger" {
			bg = bgBad
		}
		if base+i == hover {
			bg = bgHover
		}
		txt := " " + b.label + " "
		if key != "" {
			txt = " " + cYellow + bold + key + reset + bg + cWhite + " " + b.label + " "
		}
		wd := vis(txt)
		if x+wd > f.w && x > 2 {
			f.add(line)
			f.add("")
			line, x = "  ", 2
		}
		b.y = len(f.lines)
		b.x0, b.x1 = f.left+x, f.left+x+wd-1
		f.buttons = append(f.buttons, b)
		line += bg + cWhite + txt + reset + " "
		x += wd + 1
	}
	f.add(line)
}

func (u *consoleUI) render() {
	w, h, _ := u.size()
	cw := min(max(w-2, 40), 92)
	f := &frame{w: cw, left: max(0, (w-cw)/2)}
	switch u.screen {
	case "consent":
		u.drawConsent(f)
	case "diag":
		u.drawDiag(f, h)
	case "confirm-exit", "confirm-service", "confirm-unservice":
		u.drawConfirm(f)
	case "chat":
		u.drawChat(f, h)
	default:
		u.drawMain(f, h)
	}
	if len(f.lines) > h {
		f.lines = f.lines[:h]
	}
	pad := strings.Repeat(" ", f.left)
	var sb strings.Builder
	sb.WriteString("\x1b[H")
	for i, l := range f.lines {
		sb.WriteString(pad + l + reset + "\x1b[K")
		if i < len(f.lines)-1 {
			sb.WriteString("\r\n")
		}
	}
	sb.WriteString("\x1b[J")
	u.mu.Lock()
	u.buttons = f.buttons
	u.mu.Unlock()
	u.write(sb.String())
}

func (u *consoleUI) titleBar(f *frame, sub string) {
	left := bgTitle + cWhite + bold + " ◆ Удалённая помощь" + reset + bgTitle + cWhite + u.d.conf.wrap(" · ", "")
	if sub != "" {
		left += " · " + sub
	}
	right := "v" + version + " "
	f.add(left + strings.Repeat(" ", max(1, f.w-vis(left)-len(right))) + right + reset)
}

func dot(color string) string { return color + "●" + reset + " " }

func ago(t time.Time) string {
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return "только что"
	case d < time.Hour:
		return fmt.Sprintf("%d мин", int(d.Minutes()))
	default:
		return fmt.Sprintf("%d ч %d мин", int(d.Hours()), int(d.Minutes())%60)
	}
}

func (u *consoleUI) drawMain(f *frame, h int) {
	st, logs := u.d.snapshot()
	u.titleBar(f, "")
	f.add("")
	big := bigID(st.ID)
	idColor := cCyan + bold
	if st.Link != linkOnline {
		idColor = cGray + bold
	}
	f.add("  " + cGray + "Ваш ID — назовите его оператору" + reset)
	copyBtn := button{label: "Копировать ID", key: 'C', act: u.copyID}
	for i, r := range big {
		line := "   " + idColor + r + reset
		if i == 1 {
			fb := &frame{w: f.w, left: f.left}
			fb.lines = make([]string, len(f.lines))
			fb.buttonsRow([]button{copyBtn}, u.hover, 0)
			line += "     " + strings.TrimPrefix(fb.lines[len(fb.lines)-1], "  ")
			b := fb.buttons[0]
			b.x0 += 3 + vis(r) + 5 - 2
			b.x1 += 3 + vis(r) + 5 - 2
			f.buttons = append(f.buttons, b)
		}
		f.add(line)
	}
	if u.flash != "" && time.Now().Before(u.flashUntil) {
		f.add("   " + cGreen + "✔ " + u.flash + reset)
	} else {
		f.add("")
	}
	f.rule("Состояние")
	// server
	switch st.Link {
	case linkOnline:
		f.kv("Сервер", dot(cGreen)+cGreen+"подключено"+reset+cGray+" · "+ago(st.Since)+reset)
	case linkConnecting:
		f.kv("Сервер", dot(cYellow)+cYellow+"подключаемся…"+reset)
	case linkOffline:
		next := ""
		if !st.NextTry.IsZero() {
			if s := int(time.Until(st.NextTry).Seconds()) + 1; s > 0 {
				next = cGray + fmt.Sprintf(" · повтор через %d с", s) + reset
			}
		}
		f.kv("Сервер", dot(cRed)+cRed+"нет связи"+reset+next)
		reason := st.LinkErr
		hint := ""
		if st.Diag != nil && !st.Diag.Good && time.Since(st.Diag.At) < 10*time.Minute {
			reason, hint = st.Diag.Verdict, st.Diag.Hint
		}
		if reason != "" {
			f.add("  " + strings.Repeat(" ", 12) + cRed + "Причина: " + reset + cut(reason, f.w-24))
		}
		if hint != "" {
			f.add("  " + strings.Repeat(" ", 12) + cYellow + "→ " + reset + cut(hint, f.w-17))
		}
		if st.DiagBusy {
			f.add("  " + strings.Repeat(" ", 12) + cGray + "проверяем сеть…" + reset)
		}
	case linkReplaced:
		if serviceState() == "running" {
			f.kv("Сервер", dot(cBlue)+"доступ обеспечивает служба Windows"+reset)
		} else {
			f.kv("Сервер", dot(cYellow)+"работает другая копия программы"+reset+cGray+" · R — подключиться здесь"+reset)
		}
	case linkForgotten:
		f.kv("Сервер", dot(cYellow)+"оператор удалил этот компьютер из списка"+reset+cGray+" · R — подключиться снова"+reset)
	case linkStopped:
		f.kv("Сервер", dot(cBlue)+"работу продолжает новое окно программы"+reset)
	}
	// operator
	switch {
	case st.Paused:
		f.kv("Оператор", cYellow+"⏸ доступ приостановлен"+reset+cGray+" · P — возобновить"+reset)
	case st.Sessions > 0 || !st.LastOp.IsZero() && time.Since(st.LastOp) < 2*time.Minute:
		f.kv("Оператор", dot(cGreen)+cGreen+bold+"работает сейчас"+reset)
	case !st.LastOp.IsZero():
		f.kv("Оператор", dot(cGray)+"не подключён"+cGray+" · последнее действие "+ago(st.LastOp)+" назад"+reset)
	default:
		f.kv("Оператор", dot(cGray)+"не подключён")
	}
	if u.svc {
		f.kv("Права", cViolet+"▲ служба Windows"+reset+cGray+" · полный доступ, работает и без этого окна"+reset)
	} else if st.Elevated {
		f.kv("Права", cViolet+"▲ администратор"+reset+cGray+" · полный доступ к системе"+reset)
	} else {
		f.kv("Права", cYellow+"▽ обычный пользователь"+reset+cGray+" · A — дать права администратора"+reset)
	}
	if s := serviceState(); s != "" {
		f.kv("Служба", dot(cBlue)+"установлена ("+map[string]string{"running": "работает", "stopped": "остановлена"}[s]+")"+reset)
	}
	if st.Awake != "" {
		f.kv("Питание", cGray+st.Awake+reset)
	}
	if st.Proxy != "" && !strings.HasPrefix(st.Proxy, "нет") {
		f.kv("Прокси", cGray+cut(st.Proxy, f.w-16)+reset)
	}
	f.rule("Журнал")
	room := h - len(f.lines) - 3
	if room < 1 {
		room = 1
	}
	if len(logs) == 0 {
		f.add("  " + cGray + "здесь появятся действия оператора" + reset)
		room--
	}
	end := len(logs) - u.logScroll
	if end < 0 {
		end = 0
	}
	start := max(0, end-room)
	for _, l := range logs[start:end] {
		mark, col := "•", cGray
		switch l.Kind {
		case "read":
			mark, col = "◦", cBlue
		case "write":
			mark, col = "✎", cYellow
		case "deny":
			mark, col = "✖", cRed
		case "warn":
			mark, col = "!", cYellow
		case "msg":
			mark, col = "✉", cViolet
		case "info":
			mark, col = "•", cGreen
		case "chat-op":
			mark, col = "✉", cViolet
			l.Text = cViolet + "Оператор: " + reset + l.Text
		case "chat-me":
			mark, col = "✉", cCyan
			l.Text = cCyan + "Вы: " + reset + l.Text
		}
		f.add("  " + cDim + l.T.Format("15:04:05") + reset + " " + col + mark + reset + " " + cut(l.Text, f.w-15))
	}
	for len(f.lines) < h-2 {
		f.add("")
	}
	var bs []button
	if !st.Elevated && !u.svc {
		bs = append(bs, button{label: "Права админа", key: 'A', act: u.askElevate})
	}
	if st.Paused {
		bs = append(bs, button{label: "Продолжить", key: 'P', act: func() { u.setPaused(false) }, style: "primary"})
	} else {
		bs = append(bs, button{label: "Пауза", key: 'P', act: func() { u.setPaused(true) }})
	}
	bs = append(bs, button{label: "Чат", key: 'T', act: u.openChat})
	bs = append(bs, button{label: "Диагностика", key: 'D', act: u.openDiag})
	if st.Link == linkReplaced || st.Link == linkForgotten || st.Link == linkOffline {
		bs = append(bs, button{label: "Подключить", key: 'R', act: u.reconnect, style: "primary"})
	}
	if serviceState() == "" {
		bs = append(bs, button{label: "Служба", key: 'S', act: func() { u.screen = "confirm-service" }})
	} else {
		bs = append(bs, button{label: "Удалить службу", key: 'S', act: func() { u.screen = "confirm-unservice" }})
	}
	quit := u.askExit
	if u.svc { // the service keeps working without the window
		quit = func() { u.quit = true }
	}
	bs = append(bs, button{label: "Выход", key: 'Q', act: quit})
	f.buttonsRow(bs, u.hover, len(f.buttons))
}

func (u *consoleUI) drawDiag(f *frame, h int) {
	st, _ := u.d.snapshot()
	u.titleBar(f, "диагностика")
	f.add("")
	r := st.Diag
	switch {
	case st.DiagBusy:
		f.add("  " + cYellow + "◌ Проверяем сеть, интернет и сервер… (до 20 секунд)" + reset)
	case r == nil:
		f.add("  " + cGray + "Нажмите R, чтобы проверить." + reset)
	default:
		col, bg := cGreen, "\x1b[48;2;35;134;54m"
		if !r.Good {
			col, bg = cRed, bgBad
		}
		_ = col
		f.add("  " + bg + cWhite + bold + " " + upFirst(cut(r.Verdict, f.w-8)) + " " + reset)
		if r.Hint != "" {
			for _, l := range wrap(r.Hint, f.w-6) {
				f.add("  " + cYellow + "→ " + reset + l)
			}
		}
		f.add("  " + cDim + "проверено в " + r.At.Format("15:04:05") + reset)
		group := ""
		for _, c := range r.Checks {
			if len(f.lines) >= h-3 {
				f.add("  " + cGray + "… (окно мало: разверните его, чтобы увидеть всё)" + reset)
				break
			}
			if c.Group != group {
				group = c.Group
				f.rule(group)
			}
			mark := cRed + "✖" + reset
			if c.OK {
				mark = cGreen + "✔" + reset
			} else if c.Warn {
				mark = cYellow + "!" + reset
			}
			name := cut(c.Name, 34)
			f.add("  " + mark + " " + padR(name, 35) + cGray + cut(c.Detail, f.w-41) + reset)
		}
	}
	for len(f.lines) < h-2 {
		f.add("")
	}
	f.buttonsRow([]button{
		{label: "Проверить снова", key: 'R', act: u.runDiag, style: "primary"},
		{label: "Назад", key: 0x1B, act: func() { u.screen = "main" }},
	}, u.hover, 0)
}

func wrap(s string, w int) []string {
	var out []string
	line := ""
	for _, word := range strings.Fields(s) {
		if line != "" && utf8.RuneCountInString(line)+1+utf8.RuneCountInString(word) > w {
			out = append(out, line)
			line = ""
		}
		if line != "" {
			line += " "
		}
		line += word
	}
	if line != "" {
		out = append(out, line)
	}
	return out
}

func (u *consoleUI) drawConfirm(f *frame) {
	u.titleBar(f, "")
	f.add("")
	var title string
	var text []string
	var yes button
	switch u.screen {
	case "confirm-exit":
		title = "Закрыть программу?"
		text = []string{"Оператор сейчас работает с компьютером. После закрытия его доступ сразу прекратится."}
		yes = button{label: "Закрыть", key: 'Y', act: func() { u.quit = true }, style: "danger"}
	case "confirm-service":
		title = "Установить постоянный доступ (служба Windows)?"
		text = []string{
			"Оператор сможет подключаться к компьютеру, даже когда это окно закрыто и после перезагрузки. ID останется тем же.",
			"Убрать постоянный доступ можно в любой момент: запустите программу и нажмите «Удалить службу».",
			"Нужны права администратора — Windows покажет запрос.",
		}
		yes = button{label: "Установить", key: 'Y', act: u.installService, style: "primary"}
	case "confirm-unservice":
		title = "Удалить службу постоянного доступа?"
		text = []string{"Оператор сможет подключаться только пока открыто окно этой программы.", "Нужны права администратора — Windows покажет запрос."}
		yes = button{label: "Удалить", key: 'Y', act: u.uninstallService, style: "danger"}
	}
	f.add("  " + bold + cWhite + title + reset)
	f.add("")
	for _, p := range text {
		for _, l := range wrap(p, f.w-6) {
			f.add("  " + l)
		}
		f.add("")
	}
	f.buttonsRow([]button{yes, {label: "Отмена", key: 'N', act: func() { u.screen = "main" }}}, u.hover, 0)
}

func (u *consoleUI) drawConsent(f *frame) {
	u.titleBar(f, "")
	f.add("")
	f.add("  " + bold + cWhite + "Перед началом" + reset)
	f.add("")
	paras := []string{
		"Эта программа даёт оператору сервера помощи" + u.d.conf.wrap(" «", "»") + " удалённый доступ к компьютеру: файлы, программы, настройки, экран, мышь и клавиатура.",
		"Подключиться может только оператор через этот сервер. Сам компьютер не принимает входящих подключений из сети.",
		"Все действия оператора видны в этом окне. Перед изменениями сохраняются резервные копии. Пауза — клавиша P, полное отключение — закрыть окно.",
	}
	for _, p := range paras {
		for _, l := range wrap(p, f.w-6) {
			f.add("  " + l)
		}
		f.add("")
	}
	f.buttonsRow([]button{
		{label: "Согласен, продолжить", key: 'Y', act: func() { u.screen = "main" }, style: "primary"},
		{label: "Выход", key: 'Q', act: func() { u.quit = true }},
	}, u.hover, 0)
}

// ---- actions ----

func (u *consoleUI) copyID() {
	st, _ := u.d.snapshot()
	if st.ID <= 0 {
		u.setFlash("номер ещё не получен")
		return
	}
	if err := clipboardSet(fmt.Sprintf("%05d", st.ID)); err != nil {
		u.setFlash("не удалось скопировать: " + err.Error())
		return
	}
	u.setFlash(fmt.Sprintf("ID %s скопирован в буфер обмена", formatID(st.ID)))
}

func (u *consoleUI) askElevate() {
	go func() {
		if err := u.d.elevate(); err != nil && !uacCancelled(err) {
			u.d.addLog("warn", "не удалось запросить права: "+err.Error())
		}
	}()
}

func (u *consoleUI) askExit() {
	st, _ := u.d.snapshot()
	if st.Sessions > 0 {
		u.screen = "confirm-exit"
		return
	}
	u.quit = true
}

func (u *consoleUI) openDiag() {
	u.screen = "diag"
	st, _ := u.d.snapshot()
	if !st.DiagBusy && (st.Diag == nil || time.Since(st.Diag.At) > time.Minute) {
		u.runDiag()
	}
}

func (u *consoleUI) runDiag() {
	st, _ := u.d.snapshot()
	if st.DiagBusy {
		return
	}
	if u.svc {
		u.toService("diag")
		return
	}
	resetProxyCache()
	go u.d.runDiag(context.Background())
}

func (u *consoleUI) serviceHelper(flag string) error {
	if isElevated() {
		if flag == "-install-service" {
			return deskInstallService(u.d.exe, u.d.dataDir)
		}
		return deskUninstallService(false)
	}
	errFile := filepath.Join(u.d.dataDir, "service-error.txt")
	_ = os.Remove(errFile)
	if err := runElevated(u.d.exe, []string{"desk", flag, "-data", u.d.dataDir}); err != nil {
		if uacCancelled(err) {
			return errors.New("в правах администратора отказано")
		}
		return err
	}
	// the elevated helper runs in its own window and exits; wait for the result
	for i := 0; i < 60; i++ {
		time.Sleep(500 * time.Millisecond)
		if e := readSmall(errFile); e != "" {
			return errors.New(e)
		}
		s := serviceState()
		if flag == "-install-service" && s == "running" || flag == "-uninstall-service" && s == "" {
			return nil
		}
	}
	return errors.New("служба не ответила вовремя")
}

func (u *consoleUI) installService() {
	u.screen = "main"
	u.d.addLog("info", "устанавливаем службу…")
	go func() {
		if err := u.serviceHelper("-install-service"); err != nil {
			u.d.addLog("warn", "служба не установлена: "+err.Error())
			return
		}
		u.d.addLog("info", "служба установлена: доступ сохранится и без этого окна")
	}()
}

func (u *consoleUI) uninstallService() {
	u.screen = "main"
	go func() {
		if err := u.serviceHelper("-uninstall-service"); err != nil {
			u.setFlash("")
			u.d.addLog("warn", "служба не удалена: "+err.Error())
			return
		}
		u.d.addLog("info", "служба удалена")
		u.d.reconnect()
	}()
}

// ---- loops ----

func (u *consoleUI) handle(e uiEvent) {
	if u.screen == "chat" && e.key != 0 && u.chatKey(e) {
		return
	}
	switch {
	case e.resize:
		u.write("\x1b[2J")
	case e.move:
		u.mouseX, u.mouseY = e.x, e.y
		u.hover = -1
		u.mu.Lock()
		for i, b := range u.buttons {
			if e.y == b.y && e.x >= b.x0 && e.x <= b.x1 {
				u.hover = i
			}
		}
		u.mu.Unlock()
	case e.wheel != 0:
		if u.screen == "main" {
			u.logScroll = max(0, u.logScroll+e.wheel)
		}
	case e.click:
		u.mu.Lock()
		var act func()
		for _, b := range u.buttons {
			if e.y == b.y && e.x >= b.x0 && e.x <= b.x1 {
				act = b.act
			}
		}
		u.mu.Unlock()
		if act != nil {
			act()
		}
	case e.key != 0 && !e.ctrl:
		u.mu.Lock()
		var act func()
		for _, b := range u.buttons {
			if b.key == e.key {
				act = b.act
			}
		}
		u.mu.Unlock()
		if act != nil {
			act()
		} else if e.key == 0x26 { // arrows scroll the log
			u.logScroll++
		} else if e.key == 0x28 {
			u.logScroll = max(0, u.logScroll-1)
		}
	}
}

// consent asks once per data directory.
func (u *consoleUI) consent() bool {
	p := filepath.Join(u.d.dataDir, "consent.txt")
	if readSmall(p) != "" {
		return true
	}
	u.screen = "consent"
	for !u.quit && u.screen == "consent" {
		u.render()
		u.handle(<-u.events)
	}
	if u.quit {
		return false
	}
	_ = os.WriteFile(p, []byte(time.Now().Format(time.RFC3339)), 0o600)
	return true
}

// loop runs the window with its own link. It returns true when the Windows service has taken the
// link over (installed from this window), so the caller switches to service mode.
func (u *consoleUI) loop(ctx context.Context) bool {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for !u.quit {
		st, _ := u.d.snapshot()
		if st.Link == linkStopped && u.screen == "main" {
			u.render()
			time.Sleep(2 * time.Second)
			break
		}
		if st.Link == linkReplaced && serviceState() == "running" {
			return true
		}
		u.chatNotice()
		u.render()
		select {
		case <-ctx.Done():
			u.quit = true
		case e := <-u.events:
			u.handle(e)
		case <-u.d.notify:
		case <-tick.C:
		}
	}
	return false
}

// serviceMode: the service holds the link; the window shows its state and passes requests to it.
// It returns true when the service has been removed and the window should carry on by itself.
func (u *consoleUI) serviceMode(ctx context.Context) bool {
	u.svc = true
	defer func() { u.svc = false }()
	if u.screen != "diag" {
		u.screen = "main"
	}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for !u.quit {
		if serviceState() == "" {
			u.d.update(func(s *DeskState) { *s = DeskState{ID: s.ID, Diag: s.Diag} })
			u.d.mu.Lock()
			u.d.logs = nil
			u.d.mu.Unlock()
			u.d.addLog("info", "служба удалена, окно продолжает работу само")
			return true
		}
		u.syncService()
		u.chatNotice()
		u.render()
		select {
		case <-ctx.Done():
			return false
		case e := <-u.events:
			u.handle(e)
		case <-tick.C:
		}
	}
	return false
}

func upFirst(s string) string {
	r := []rune(s)
	if len(r) == 0 {
		return s
	}
	return strings.ToUpper(string(r[:1])) + string(r[1:])
}

// ---- service mode: the state comes from the service, requests go to it ----

func (u *consoleUI) toService(cmd string) {
	select {
	case u.svcQ <- cmd:
	default:
		u.setFlash("служба не успевает принимать команды, попробуйте позже")
		return
	}
	u.svcAsked = time.Now()
	if cmd == "diag" {
		u.d.update(func(s *DeskState) { s.DiagBusy = true })
	}
}

func (u *consoleUI) setPaused(p bool) {
	if !u.svc {
		u.d.setPaused(p)
		return
	}
	u.toService(map[bool]string{true: "pause", false: "resume"}[p])
	u.d.update(func(s *DeskState) { s.Paused = p })
}

func (u *consoleUI) reconnect() {
	if u.svc {
		u.toService("reconnect")
		return
	}
	u.d.reconnect()
}

// syncService copies the service's state into the window's (unused) Desk, so the usual screens show it.
func (u *consoleUI) syncService() {
	ss, ok := readServiceStatus()
	state := serviceState()
	u.d.update(func(s *DeskState) {
		busy := s.DiagBusy
		if ok && ss.Updated.After(time.Now().Add(-2*time.Minute)) && state == "running" {
			*s = ss.DeskState
			if busy && (ss.Diag == nil || time.Since(ss.Diag.At) > 30*time.Second) && !ss.DiagBusy {
				s.DiagBusy = time.Since(u.svcAsked) < 40*time.Second // asked, the service has not picked it up yet
			}
			return
		}
		s.Link, s.Sessions, s.Elevated = linkOffline, 0, true
		s.ID = ss.ID
		s.LinkErr = "служба не отвечает (" + map[bool]string{true: state, false: "нет данных"}[state != ""] + ")"
	})
	if ok {
		u.d.mu.Lock()
		u.d.logs = ss.Log
		u.d.mu.Unlock()
	}
}
