//go:build windows

package main

// UPnP: asks the operator's router to forward the direct port, so that a PC outside the network can reach
// this app. Many routers have UPnP off; then only LAN and VPN addresses are offered.

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type upnpMap struct {
	mu       sync.Mutex
	ctrl     string // control URL
	svc      string // service type
	local    string
	port     int
	ext      string
	mapped   bool // AddPortMapping succeeded and the mapping is not removed yet
	closed   bool
	stop     chan struct{}
	stopOnce sync.Once
}

func newUpnp() *upnpMap { return &upnpMap{stop: make(chan struct{})} }

// client never follows redirects: the router's answer must come from the address it was asked at.
func upnpClient() *http.Client {
	return &http.Client{Timeout: 4 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (u *upnpMap) external() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.ext
}

func (u *upnpMap) open(port int) {
	loc, local, err := ssdp()
	if err != nil {
		return
	}
	ctrl, svc, err := igdControl(loc)
	if err != nil {
		return
	}
	u.mu.Lock()
	u.ctrl, u.svc, u.local, u.port = ctrl, svc, local, port
	u.mu.Unlock()
	for {
		if err := u.soap("AddPortMapping", fmt.Sprintf("<NewRemoteHost></NewRemoteHost><NewExternalPort>%d</NewExternalPort><NewProtocol>TCP</NewProtocol>"+
			"<NewInternalPort>%d</NewInternalPort><NewInternalClient>%s</NewInternalClient><NewEnabled>1</NewEnabled>"+
			"<NewPortMappingDescription>mcp016 operator</NewPortMappingDescription><NewLeaseDuration>3600</NewLeaseDuration>", port, port, local), nil); err == nil {
			u.mu.Lock()
			closed := u.closed
			u.mapped = !closed
			u.mu.Unlock()
			if closed { // close() ran while the request was in flight: undo it here
				u.deleteMapping(port)
				return
			}
			var ip struct {
				IP string `xml:"Body>GetExternalIPAddressResponse>NewExternalIPAddress"`
			}
			if u.soap("GetExternalIPAddress", "", &ip) == nil && publicIP(net.ParseIP(ip.IP)) {
				u.mu.Lock()
				u.ext = net.JoinHostPort(ip.IP, fmt.Sprint(port))
				u.mu.Unlock()
			}
		}
		select {
		case <-u.stop:
			return
		case <-time.After(50 * time.Minute):
		}
	}
}

// publicIP: a routable address; private and carrier-grade NAT (100.64.0.0/10) ones are not reachable from outside.
func publicIP(ip net.IP) bool {
	if ip == nil || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
		return false
	}
	if v4 := ip.To4(); v4 != nil && v4[0] == 100 && v4[1]&0xc0 == 64 {
		return false
	}
	return true
}

func (u *upnpMap) deleteMapping(port int) {
	_ = u.soap("DeletePortMapping", fmt.Sprintf("<NewRemoteHost></NewRemoteHost><NewExternalPort>%d</NewExternalPort><NewProtocol>TCP</NewProtocol>", port), nil)
}

func (u *upnpMap) close() {
	u.stopOnce.Do(func() {
		if u.stop != nil {
			close(u.stop)
		}
		u.mu.Lock()
		u.closed = true
		on, port := u.mapped, u.port
		u.mapped = false
		u.mu.Unlock()
		if on { // removed whether or not the outside address was ever learned
			u.deleteMapping(port)
		}
	})
}

func (u *upnpMap) soap(action, args string, out any) error {
	u.mu.Lock()
	ctrl, svc := u.ctrl, u.svc
	u.mu.Unlock()
	body := `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>` +
		`<u:` + action + ` xmlns:u="` + svc + `">` + args + `</u:` + action + `></s:Body></s:Envelope>`
	req, _ := http.NewRequest("POST", ctrl, strings.NewReader(body))
	req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
	req.Header.Set("SOAPAction", `"`+svc+"#"+action+`"`)
	r, err := upnpClient().Do(req)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if r.StatusCode != 200 {
		return fmt.Errorf("upnp %s: %d", action, r.StatusCode)
	}
	if out != nil {
		return xml.Unmarshal(b, out)
	}
	return nil
}

// sameHost: the description URL must point at the very device that answered, on a private network
// (anything else lets a stray device on the LAN make this PC talk to hosts of its choosing).
func sameHost(u string, ip net.IP) bool {
	p, err := url.Parse(u)
	if err != nil || p.Scheme != "http" {
		return false
	}
	h := net.ParseIP(p.Hostname())
	return h != nil && ip != nil && h.Equal(ip) && (h.IsPrivate() || h.IsLinkLocalUnicast())
}

// ssdp finds the router's description URL and the local address that reaches it.
func ssdp() (string, string, error) {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		return "", "", err
	}
	defer c.Close()
	dst := &net.UDPAddr{IP: net.IPv4(239, 255, 255, 250), Port: 1900}
	for _, st := range []string{"urn:schemas-upnp-org:device:InternetGatewayDevice:1", "urn:schemas-upnp-org:device:InternetGatewayDevice:2"} {
		m := "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: " + st + "\r\n\r\n"
		_, _ = c.WriteTo([]byte(m), dst)
	}
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	b := make([]byte, 2048)
	for {
		n, from, err := c.ReadFrom(b)
		if err != nil {
			return "", "", err
		}
		ua, _ := from.(*net.UDPAddr)
		for _, l := range strings.Split(string(b[:n]), "\r\n") {
			if k, v, ok := strings.Cut(l, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "location") {
				loc := strings.TrimSpace(v)
				if ua == nil || !sameHost(loc, ua.IP) {
					continue
				}
				// the local address on the router's side
				uc, err := net.Dial("udp4", from.String())
				if err != nil {
					continue
				}
				local := uc.LocalAddr().(*net.UDPAddr).IP.String()
				uc.Close()
				return loc, local, nil
			}
		}
	}
}

func igdControl(loc string) (string, string, error) {
	r, err := upnpClient().Get(loc)
	if err != nil {
		return "", "", err
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(r.Body, 256<<10))
	type service struct {
		Type string `xml:"serviceType"`
		Ctrl string `xml:"controlURL"`
	}
	var walk func(d *xml.Decoder) (service, bool)
	walk = func(d *xml.Decoder) (service, bool) {
		for {
			t, err := d.Token()
			if err != nil {
				return service{}, false
			}
			if se, ok := t.(xml.StartElement); ok && se.Name.Local == "service" {
				var s service
				if d.DecodeElement(&s, &se) == nil && (strings.Contains(s.Type, "WANIPConnection") || strings.Contains(s.Type, "WANPPPConnection")) {
					return s, true
				}
			}
		}
	}
	s, ok := walk(xml.NewDecoder(bytes.NewReader(b)))
	if !ok {
		return "", "", fmt.Errorf("no WAN service")
	}
	bu, _ := url.Parse(loc)
	cu, err := bu.Parse(s.Ctrl)
	if err != nil {
		return "", "", err
	}
	if cu.Host != bu.Host || (cu.Scheme != "http" && cu.Scheme != "https") {
		return "", "", errors.New("control URL is on another host")
	}
	return cu.String(), s.Type, nil
}
