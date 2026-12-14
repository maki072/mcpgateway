package main

// Automatic agent updates: a PC that connects with an older version than the client exe the gateway serves
// gets the same update as `rd update`, once the operator is not working with it.

import (
	"bytes"
	"context"
	"log"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var verMarkRe = regexp.MustCompile(`MCPWINVER=(\d+\.\d+\.\d+);`)

// exeVersion reads the version mark mcpwin carries; "" for builds older than the mark.
func exeVersion(bin []byte) string {
	i := bytes.Index(bin, []byte("MCPWINVER="))
	for i >= 0 {
		if m := verMarkRe.FindSubmatch(bin[i:min(i+40, len(bin))]); m != nil {
			return string(m[1])
		}
		j := bytes.Index(bin[i+1:], []byte("MCPWINVER="))
		if j < 0 {
			break
		}
		i += 1 + j
	}
	return ""
}

// olderVer: a is a lower version than b. An unreadable version is never "older", so nothing is downgraded.
func olderVer(a, b string) bool {
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	if len(x) != 3 || len(y) != 3 {
		return false
	}
	for i := range x {
		n, err1 := strconv.Atoi(x[i])
		m, err2 := strconv.Atoi(y[i])
		if err1 != nil || err2 != nil {
			return false
		}
		if n != m {
			return n < m
		}
	}
	return false
}

// exeVer is the version of the client exe the gateway serves now; "" if there is none.
func (h *deskHub) exeVer() string {
	bin, sum, err := h.binary(false)
	if err != nil {
		return ""
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.verSum != sum {
		h.verSum, h.verExe = sum, exeVersion(bin)
	}
	return h.verExe
}

// autoUpdateDue says whether this connection has to be updated now, and to which version.
func (h *deskHub) autoUpdateDue(lv *deskLive) (from, to string) {
	if h.cfg.NoAutoUpdate {
		return "", ""
	}
	if h.exeVer() == "" {
		return "", ""
	}
	lv.mu.Lock()
	busy := lv.paused || lv.sessions > 0 || lv.viewing > 0
	lv.mu.Unlock()

	h.mu.Lock()
	defer h.mu.Unlock()
	ag := h.agents[lv.id]
	if busy || ag == nil || h.live[lv.id] != lv || ag.NoUpdate || !olderVer(ag.Ver, h.verExe) || h.updTried[lv.id] == h.verExe {
		return "", ""
	}
	if h.updTried == nil {
		h.updTried = map[int]string{}
	}
	h.updTried[lv.id] = h.verExe // one attempt per version until the gateway restarts
	return ag.Ver, h.verExe
}

// autoUpdate watches one connection of a PC until it has been updated or goes away.
func (a *App) autoUpdate(lv *deskLive) {
	wait := 20 * time.Second // let a new connection settle
	for {
		select {
		case <-lv.done:
			return
		case <-time.After(wait):
		}
		wait = time.Minute
		from, to := a.desk.autoUpdateDue(lv)
		if to == "" {
			continue
		}
		a.desk.updSlot <- struct{}{} // two uploads at a time
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		out, _, err := a.deskPush(ctx, lv.id, "automatic update "+from+" → "+to)
		cancel()
		<-a.desk.updSlot
		ev := map[string]any{"ev": "desk_autoupdate", "id": lv.id, "from": from, "to": to, "ok": err == nil && strings.Contains(out, "updated ("), "out": clip(out, 400)}
		if err != nil {
			ev["err"] = err.Error()
		}
		a.audit.log(ev)
		log.Printf("desk auto-update pc-%05d %s → %s: ok=%v", lv.id, from, to, ev["ok"])
		return
	}
}
