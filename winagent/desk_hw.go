package main

import (
	"runtime"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// deskHW is a short hardware summary sent to the gateway on connect (shown in its web UI).
// Everything comes from the registry and plain Win32 calls: quick, no WMI.
type deskHW struct {
	CPU   string     `json:"cpu,omitempty"`
	Cores int        `json:"cores,omitempty"`
	RAMMB int        `json:"ram_mb,omitempty"`
	Model string     `json:"model,omitempty"`
	Board string     `json:"board,omitempty"`
	GPU   []string   `json:"gpu,omitempty"`
	Disks []deskDisk `json:"disks,omitempty"`
	IPs   []string   `json:"ips,omitempty"`
	MACs  []string   `json:"macs,omitempty"`
	Boot  time.Time  `json:"boot,omitempty"`
}

type deskDisk struct {
	Name  string `json:"name"`
	Total uint64 `json:"total"`
	Free  uint64 `json:"free"`
}

var (
	kernel32Hw           = windows.NewLazySystemDLL("kernel32.dll")
	procGlobalMemoryEx   = kernel32Hw.NewProc("GlobalMemoryStatusEx")
	procGetTickCount64Hw = kernel32Hw.NewProc("GetTickCount64")
)

func regStr(k registry.Key, path, name string) string {
	h, err := registry.OpenKey(k, path, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer h.Close()
	s, _, _ := h.GetStringValue(name)
	return strings.TrimSpace(s)
}

// junk filters what board makers leave in unfilled SMBIOS fields.
func junk(s string) bool {
	l := strings.ToLower(s)
	return l == "" || strings.Contains(l, "to be filled") || strings.Contains(l, "default string") || l == "system product name" || l == "system manufacturer" || l == "o.e.m."
}

func join2(a, b string) string {
	if junk(a) {
		a = ""
	}
	if junk(b) {
		b = ""
	}
	return strings.TrimSpace(a + " " + b)
}

func hardware() *deskHW {
	hw := &deskHW{Cores: runtime.NumCPU()}
	hw.CPU = regStr(registry.LOCAL_MACHINE, `HARDWARE\DESCRIPTION\System\CentralProcessor\0`, "ProcessorNameString")
	const bios = `HARDWARE\DESCRIPTION\System\BIOS`
	hw.Model = join2(regStr(registry.LOCAL_MACHINE, bios, "SystemManufacturer"), regStr(registry.LOCAL_MACHINE, bios, "SystemProductName"))
	hw.Board = join2(regStr(registry.LOCAL_MACHINE, bios, "BaseBoardManufacturer"), regStr(registry.LOCAL_MACHINE, bios, "BaseBoardProduct"))

	var ms struct {
		Length, MemoryLoad                           uint32
		TotalPhys, AvailPhys, TotalPageFile          uint64
		AvailPageFile, TotalVirtual, AvailVirtual, X uint64
	}
	ms.Length = uint32(unsafe.Sizeof(ms))
	if r, _, _ := procGlobalMemoryEx.Call(uintptr(unsafe.Pointer(&ms))); r != 0 {
		hw.RAMMB = int(ms.TotalPhys >> 20)
	}
	if ms, _, _ := procGetTickCount64Hw.Call(); ms != 0 {
		hw.Boot = time.Now().Add(-time.Duration(ms) * time.Millisecond).Truncate(time.Minute)
	}

	// display adapters: the class key of the "Display" device class
	const gpuClass = `SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}`
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, gpuClass, registry.ENUMERATE_SUB_KEYS); err == nil {
		subs, _ := k.ReadSubKeyNames(32)
		k.Close()
		seen := map[string]bool{}
		for _, s := range subs {
			d := regStr(registry.LOCAL_MACHINE, gpuClass+`\`+s, "DriverDesc")
			if d != "" && !seen[d] && !strings.Contains(strings.ToLower(d), "basic display") && !strings.Contains(strings.ToLower(d), "remote") {
				seen[d] = true
				hw.GPU = append(hw.GPU, d)
			}
		}
	}

	if mask, err := windows.GetLogicalDrives(); err == nil {
		for i := 0; i < 26; i++ {
			if mask&(1<<i) == 0 {
				continue
			}
			root := string(rune('A'+i)) + `:\`
			p, _ := windows.UTF16PtrFromString(root)
			if windows.GetDriveType(p) != windows.DRIVE_FIXED {
				continue
			}
			var free, total, totalFree uint64
			if windows.GetDiskFreeSpaceEx(p, &free, &total, &totalFree) == nil && total > 0 {
				hw.Disks = append(hw.Disks, deskDisk{Name: root[:2], Total: total, Free: totalFree})
			}
		}
	}

	for _, a := range adapters() {
		ok := false
		for _, ip := range a.IPs {
			if !ip.IsLinkLocalUnicast() {
				hw.IPs = append(hw.IPs, ip.String())
				ok = true
			}
		}
		if ok && a.MAC != "" {
			hw.MACs = append(hw.MACs, a.MAC)
		}
	}
	return hw
}
