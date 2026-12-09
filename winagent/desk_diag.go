package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Network diagnostics: why the agent cannot reach the gateway, in words the user understands.

type DiagCheck struct {
	Group  string // Сеть, Интернет, Сервер
	Name   string
	OK     bool
	Warn   bool // not decisive (e.g. a router that ignores ping)
	Detail string
}

type DiagReport struct {
	At      time.Time
	Verdict string // one line for the main screen
	Hint    string // what to do
	Good    bool
	Checks  []DiagCheck
}

var (
	iphlpapi         = windows.NewLazySystemDLL("iphlpapi.dll")
	procIcmpCreate   = iphlpapi.NewProc("IcmpCreateFile")
	procIcmpClose    = iphlpapi.NewProc("IcmpCloseHandle")
	procIcmpSendEcho = iphlpapi.NewProc("IcmpSendEcho")
)

// ping sends ICMP echo (IPv4, no administrator rights needed). Returns the round trip or an error.
func ping(ip net.IP, timeout time.Duration) (time.Duration, error) {
	ip4 := ip.To4()
	if ip4 == nil {
		return 0, errors.New("IPv6")
	}
	h, _, e := procIcmpCreate.Call()
	if h == uintptr(windows.InvalidHandle) || h == 0 {
		return 0, e
	}
	defer procIcmpClose.Call(h)
	data := []byte("mcpdesk-diag-ping")
	reply := make([]byte, 128+len(data))
	addr := uint32(ip4[0]) | uint32(ip4[1])<<8 | uint32(ip4[2])<<16 | uint32(ip4[3])<<24
	n, _, _ := procIcmpSendEcho.Call(h, uintptr(addr), uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)), 0,
		uintptr(unsafe.Pointer(&reply[0])), uintptr(len(reply)), uintptr(timeout/time.Millisecond))
	if n == 0 {
		return 0, errors.New("нет ответа")
	}
	status := *(*uint32)(unsafe.Pointer(&reply[4]))
	rtt := *(*uint32)(unsafe.Pointer(&reply[8]))
	if status != 0 {
		return 0, fmt.Errorf("ошибка %d", status)
	}
	return time.Duration(rtt) * time.Millisecond, nil
}

func pingBest(ip net.IP, tries int) (time.Duration, error) {
	var last error
	for i := 0; i < tries; i++ {
		d, err := ping(ip, 1500*time.Millisecond)
		if err == nil {
			return d, nil
		}
		last = err
	}
	return 0, last
}

type adapterInfo struct {
	Name     string
	IPs      []net.IP
	Gateways []net.IP
	DNS      []net.IP
	MAC      string
}

func adapters() []adapterInfo {
	var size uint32 = 16 << 10
	var buf []byte
	for i := 0; i < 3; i++ {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_INCLUDE_GATEWAYS, 0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == nil {
			break
		}
		if err != windows.ERROR_BUFFER_OVERFLOW {
			return nil
		}
	}
	var out []adapterInfo
	for a := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); a != nil; a = a.Next {
		if a.OperStatus != windows.IfOperStatusUp || a.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK || a.IfType == 131 /* tunnel */ {
			continue
		}
		ai := adapterInfo{Name: windows.UTF16PtrToString(a.FriendlyName)}
		if n := a.PhysicalAddressLength; n == 6 {
			ai.MAC = net.HardwareAddr(a.PhysicalAddress[:n]).String()
		}
		for u := a.FirstUnicastAddress; u != nil; u = u.Next {
			if ip := u.Address.IP(); ip != nil && ip.To4() != nil {
				ai.IPs = append(ai.IPs, ip)
			}
		}
		for g := a.FirstGatewayAddress; g != nil; g = g.Next {
			if ip := g.Address.IP(); ip != nil && ip.To4() != nil && !ip.IsUnspecified() {
				ai.Gateways = append(ai.Gateways, ip)
			}
		}
		for d := a.FirstDnsServerAddress; d != nil; d = d.Next {
			if ip := d.Address.IP(); ip != nil {
				ai.DNS = append(ai.DNS, ip)
			}
		}
		if len(ai.IPs) > 0 {
			out = append(out, ai)
		}
	}
	return out
}

type httpProbe struct {
	ok   bool
	date time.Time
	err  error
	code int
	ms   int
}

func probeHTTPS(ctx context.Context, url string) httpProbe {
	start := time.Now()
	req, _ := http.NewRequestWithContext(ctx, "HEAD", url, nil)
	req.Header.Set("User-Agent", "mcpdesk/"+version)
	resp, err := diagHTTPClient(8 * time.Second).Do(req)
	p := httpProbe{err: err, ms: int(time.Since(start) / time.Millisecond)}
	if err != nil {
		return p
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	p.ok, p.code = true, resp.StatusCode
	if t, err := http.ParseTime(resp.Header.Get("Date")); err == nil {
		p.date = t
	}
	return p
}

func shortErr(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	switch {
	case strings.Contains(s, "no such host"):
		return "адрес не найден (DNS)"
	case strings.Contains(s, "timeout") || strings.Contains(s, "deadline"):
		return "нет ответа"
	case strings.Contains(s, "refused"):
		return "соединение отклонено"
	case strings.Contains(s, "reset"):
		return "соединение сброшено"
	case strings.Contains(s, "certificate"):
		return "ошибка сертификата"
	case strings.Contains(s, "unreachable"):
		return "сеть недоступна"
	}
	return clip(s, 70)
}

// runDiag runs the checks in parallel (about 10 s) and stores the report for the console.
func (d *Desk) runDiag(ctx context.Context) *DiagReport {
	d.update(func(s *DeskState) { s.DiagBusy = true })
	r := diagnose(ctx, d.conf)
	d.update(func(s *DeskState) { s.Diag = r; s.DiagBusy = false })
	if !r.Good {
		d.addLog("warn", "диагностика: "+r.Verdict)
	}
	return r
}

func diagnose(ctx context.Context, conf *DeskConf) *DiagReport {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	rep := &DiagReport{At: time.Now()}
	var mu sync.Mutex
	add := func(c DiagCheck) { mu.Lock(); rep.Checks = append(rep.Checks, c); mu.Unlock() }
	var wg sync.WaitGroup
	gofn := func(f func()) { wg.Add(1); go func() { defer wg.Done(); f() }() }

	// --- local network
	ads := adapters()
	var gws []net.IP
	var dns []net.IP
	apipaOnly := len(ads) > 0
	for _, a := range ads {
		var ips []string
		for _, ip := range a.IPs {
			ips = append(ips, ip.String())
			if !ip.IsLinkLocalUnicast() {
				apipaOnly = false
			}
		}
		add(DiagCheck{Group: "Сеть", Name: "Адаптер " + a.Name, OK: true, Detail: strings.Join(ips, ", ")})
		gws = append(gws, a.Gateways...)
		dns = append(dns, a.DNS...)
	}
	if len(ads) == 0 {
		add(DiagCheck{Group: "Сеть", Name: "Сетевое подключение", Detail: "нет активных подключений"})
	}
	gwOK := map[string]bool{}
	for _, g := range uniqIPs(gws) {
		g := g
		gofn(func() {
			rtt, err := pingBest(g, 3)
			mu.Lock()
			gwOK[g.String()] = err == nil
			mu.Unlock()
			c := DiagCheck{Group: "Сеть", Name: "Роутер " + g.String(), OK: err == nil, Warn: err != nil}
			if err == nil {
				c.Detail = fmt.Sprintf("отвечает, %d мс", rtt.Milliseconds())
			} else {
				c.Detail = "не отвечает на ping"
			}
			add(c)
		})
	}
	if len(ads) > 0 && len(gws) == 0 {
		add(DiagCheck{Group: "Сеть", Name: "Основной шлюз", Detail: "не задан"})
	}
	if len(dns) > 0 {
		var s []string
		for _, ip := range uniqIPs(dns) {
			s = append(s, ip.String())
		}
		add(DiagCheck{Group: "Сеть", Name: "DNS-серверы", OK: true, Detail: strings.Join(s, ", ")})
	}

	// --- internet
	type res struct{ ru, world bool }
	var pingRU, pingWorld, dnsRU, dnsWorld, webRU, webWorld bool
	var clock []time.Time
	pings := []struct {
		ip, name string
		ru       bool
	}{{"77.88.8.8", "Яндекс DNS 77.88.8.8", true}, {"8.8.8.8", "Google DNS 8.8.8.8", false}, {"1.1.1.1", "Cloudflare 1.1.1.1", false}}
	for _, p := range pings {
		p := p
		gofn(func() {
			rtt, err := pingBest(net.ParseIP(p.ip), 2)
			mu.Lock()
			if err == nil {
				if p.ru {
					pingRU = true
				} else {
					pingWorld = true
				}
			}
			mu.Unlock()
			c := DiagCheck{Group: "Интернет", Name: "Ping " + p.name, OK: err == nil, Warn: err != nil}
			if err == nil {
				c.Detail = fmt.Sprintf("%d мс", rtt.Milliseconds())
			} else {
				c.Detail = "нет ответа"
			}
			add(c)
		})
	}
	names := []struct {
		host string
		ru   bool
	}{{"ya.ru", true}, {"vk.com", true}, {"google.com", false}, {"cloudflare.com", false}}
	for _, n := range names {
		n := n
		gofn(func() {
			rctx, c2 := context.WithTimeout(ctx, 5*time.Second)
			addrs, err := net.DefaultResolver.LookupHost(rctx, n.host)
			c2()
			mu.Lock()
			if err == nil {
				if n.ru {
					dnsRU = true
				} else {
					dnsWorld = true
				}
			}
			mu.Unlock()
			c := DiagCheck{Group: "Интернет", Name: "DNS " + n.host, OK: err == nil}
			if err == nil {
				c.Detail = addrs[0]
			} else {
				c.Detail = shortErr(err)
			}
			add(c)
			p := probeHTTPS(ctx, "https://"+n.host+"/")
			mu.Lock()
			if p.ok {
				if n.ru {
					webRU = true
				} else {
					webWorld = true
				}
				if !p.date.IsZero() {
					clock = append(clock, p.date.Add(time.Duration(p.ms/2)*time.Millisecond))
				}
			}
			mu.Unlock()
			c = DiagCheck{Group: "Интернет", Name: "Сайт https://" + n.host, OK: p.ok}
			if p.ok {
				c.Detail = fmt.Sprintf("открывается, %d мс", p.ms)
			} else {
				c.Detail = shortErr(p.err)
			}
			add(c)
		})
	}

	// --- proxy and the gateway
	px := systemProxy(conf.URL)
	var proxyOK = true
	if px.Addr != "" {
		gofn(func() {
			c, err := net.DialTimeout("tcp", px.Addr, 6*time.Second)
			if err == nil {
				c.Close()
			}
			mu.Lock()
			proxyOK = err == nil
			mu.Unlock()
			cc := DiagCheck{Group: "Сервер", Name: "Прокси " + px.String(), OK: err == nil}
			if err == nil {
				cc.Detail = "доступен"
			} else {
				cc.Detail = shortErr(err)
			}
			add(cc)
		})
	} else {
		add(DiagCheck{Group: "Сервер", Name: "Прокси", OK: true, Detail: "не используется"})
	}
	var gwDNS, gwTCP, gwTLS, gwHTTP bool
	var gwTLSErr error
	gofn(func() {
		if net.ParseIP(conf.host) == nil && px.Addr == "" {
			rctx, c2 := context.WithTimeout(ctx, 5*time.Second)
			addrs, err := net.DefaultResolver.LookupHost(rctx, conf.host)
			c2()
			gwDNS = err == nil
			c := DiagCheck{Group: "Сервер", Name: "Адрес сервера" + conf.wrapHost(" "), OK: err == nil}
			if err == nil {
				c.Detail = strings.Join(addrs, ", ")
				if conf.Hide {
					c.Detail = "найден"
				}
			} else {
				c.Detail = shortErr(err)
				add(c)
				return
			}
			add(c)
		} else {
			gwDNS = true
		}
		raw, err := dialRaw(ctx, conf.host, conf.port, px)
		gwTCP = err == nil
		c := DiagCheck{Group: "Сервер", Name: "Соединение с сервером" + conf.wrapHost(" "), OK: err == nil, Detail: "установлено"}
		if err != nil {
			c.Detail = shortErr(err)
			add(c)
			return
		}
		add(c)
		if conf.tls {
			tc := tls.Client(raw, conf.tlsConfig())
			_ = tc.SetDeadline(time.Now().Add(10 * time.Second))
			err = tc.Handshake()
			gwTLS, gwTLSErr = err == nil, err
			c := DiagCheck{Group: "Сервер", Name: "Защищённое соединение (TLS)", OK: err == nil, Detail: "в порядке"}
			if err != nil {
				c.Detail = tlsErrText(err)
				raw.Close()
				add(c)
				return
			}
			add(c)
			raw = tc
		} else {
			gwTLS = true
		}
		_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
		fmt.Fprintf(raw, "GET /agent/ping HTTP/1.1\r\nHost: %s\r\nUser-Agent: mcpdesk/%s\r\nConnection: close\r\n\r\n", conf.host, version)
		b, _ := io.ReadAll(io.LimitReader(raw, 2048))
		raw.Close()
		gwHTTP = strings.Contains(string(b), "mcpdesk-ok")
		c = DiagCheck{Group: "Сервер", Name: "Сервер помощи" + conf.wrap(" ", ""), OK: gwHTTP, Detail: "отвечает"}
		if !gwHTTP {
			first := strings.SplitN(string(b), "\r\n", 2)[0]
			if first == "" {
				first = "нет ответа"
			}
			c.Detail = "не принимает агентов: " + clip(first, 60)
		}
		add(c)
	})
	wg.Wait()

	// clock: compare with the Date header of the web sites
	skew := time.Duration(0)
	if len(clock) > 0 {
		skew = time.Since(clock[0])
		c := DiagCheck{Group: "Сеть", Name: "Часы компьютера", OK: absDur(skew) < 5*time.Minute, Detail: "верные"}
		if !c.OK {
			c.Detail = "расходятся на " + humanDur(absDur(skew))
		}
		rep.Checks = append(rep.Checks, c)
	}
	order := map[string]int{"Сеть": 0, "Интернет": 1, "Сервер": 2}
	sort.SliceStable(rep.Checks, func(i, j int) bool { return order[rep.Checks[i].Group] < order[rep.Checks[j].Group] })

	anyGW := false
	for _, v := range gwOK {
		anyGW = anyGW || v
	}
	inetIP := pingRU || pingWorld
	inetWeb := webRU || webWorld
	gwAll := gwDNS && gwTCP && gwTLS && gwHTTP
	set := func(v, h string) { rep.Verdict, rep.Hint = v, h }
	switch {
	case gwAll:
		rep.Good = true
		set("связь с сервером в порядке", "")
		if !webWorld && webRU {
			rep.Hint = "зарубежные сайты недоступны, но для работы это не мешает"
		}
	case len(ads) == 0:
		set("компьютер не подключён к сети", "Проверьте кабель или подключитесь к Wi‑Fi.")
	case apipaOnly:
		set("компьютер не получил адрес от роутера", "Перезагрузите роутер, проверьте кабель или Wi‑Fi.")
	case px.Addr != "" && !proxyOK:
		set("прокси-сервер "+px.Addr+" не отвечает", "Проверьте настройки прокси в Windows или обратитесь к администратору сети.")
	case absDur(skew) >= 5*time.Minute && (gwTLSErr != nil || !gwAll):
		set("неправильные дата или время на компьютере", "Исправьте дату и время (Параметры → Время и язык) — расхождение "+humanDur(absDur(skew))+".")
	case !inetIP && !inetWeb && len(gws) > 0 && !anyGW:
		set("роутер не отвечает", "Перезагрузите роутер и проверьте кабель или Wi‑Fi.")
	case !inetIP && !inetWeb && !(dnsRU || dnsWorld) && px.Addr == "":
		set("нет доступа в интернет", "Роутер работает, но интернета нет: проверьте оплату у провайдера или перезагрузите роутер.")
	case inetIP && !(dnsRU || dnsWorld) && px.Addr == "":
		set("не работает DNS: имена сайтов не определяются", "Перезагрузите роутер; если не поможет — укажите DNS 77.88.8.8 в настройках сети.")
	case !inetWeb && px.Addr == "" && !gwTCP:
		set("нет доступа в интернет", "Сайты не открываются. Перезагрузите роутер или обратитесь к провайдеру.")
	case !gwDNS:
		set("не удаётся найти адрес сервера помощи", "Интернет работает, но имя сервера не определяется. Сообщите об этом оператору.")
	case !gwTCP:
		v := "сервер помощи недоступен из этой сети"
		if webRU && !webWorld {
			v = "доступен только российский сегмент интернета, сервер помощи недоступен"
		}
		set(v, "Соединение блокируется (антивирус, межсетевой экран или провайдер) либо сервер выключен. Сообщите оператору.")
	case gwTLSErr != nil && isInterception(gwTLSErr):
		set("защищённое соединение подменяется", "Антивирус или прокси проверяет HTTPS: добавьте программу в исключения или отключите проверку HTTPS.")
	case !gwTLS:
		set("не удаётся установить защищённое соединение с сервером", tlsErrText(gwTLSErr))
	default:
		set("сервер помощи отвечает, но не принимает подключение", "Возможно, на сервере идут работы. Попробуйте позже или сообщите оператору.")
	}
	return rep
}

func isInterception(err error) bool {
	var ua x509.UnknownAuthorityError
	var hn x509.HostnameError
	return errors.As(err, &ua) || errors.As(err, &hn) || strings.Contains(err.Error(), "pinned")
}

func tlsErrText(err error) string {
	if err == nil {
		return ""
	}
	var inv x509.CertificateInvalidError
	switch {
	case isInterception(err):
		return "сертификат подменён (антивирус или прокси с проверкой HTTPS)"
	case errors.As(err, &inv) && inv.Reason == x509.Expired:
		return "сертификат «просрочен» — скорее всего, неверное время на компьютере"
	}
	return shortErr(err)
}

func uniqIPs(in []net.IP) []net.IP {
	seen := map[string]bool{}
	var out []net.IP
	for _, ip := range in {
		if !seen[ip.String()] {
			seen[ip.String()] = true
			out = append(out, ip)
		}
	}
	return out
}

func absDur(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

func humanDur(d time.Duration) string {
	switch {
	case d >= 48*time.Hour:
		return fmt.Sprintf("%d дн.", int(d.Hours()/24))
	case d >= 2*time.Hour:
		return fmt.Sprintf("%d ч", int(d.Hours()))
	default:
		return fmt.Sprintf("%d мин", int(d.Minutes()))
	}
}

// text renders the report for the operator ("mcpwin diag").
func (r *DiagReport) text() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "diagnostics %s: %s\n", r.At.Format("15:04:05"), r.Verdict)
	if r.Hint != "" {
		fmt.Fprintf(&sb, "hint: %s\n", r.Hint)
	}
	for _, c := range r.Checks {
		mark := "FAIL"
		if c.OK {
			mark = "ok  "
		} else if c.Warn {
			mark = "warn"
		}
		fmt.Fprintf(&sb, "  %s [%s] %s: %s\n", mark, c.Group, c.Name, c.Detail)
	}
	return sb.String()
}
