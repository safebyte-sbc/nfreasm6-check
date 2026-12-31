//go:build windows

// Copyright 2026 Safebyte Consulting S.R.L.
// SPDX-License-Identifier: Apache-2.0

package nfreasm6

// Windows transport: Npcap at layer 2. Windows has no raw IPv6 socket that
// sends fragments and extension headers exactly as built, so the packet is
// injected as an Ethernet frame. The egress comes only from GetBestRoute2 for
// the destination (selectIPv6Egress), the next hop's MAC from
// ResolveIpNetEntry2, and a separate capture handle on the same device sees
// our own injected frames (source MAC = ours) as Outgoing, so Run's "sent as
// built" check runs here too.
//
// Npcap is NOT bundled: install it from https://npcap.com/ (its own license
// applies). wpcap.dll is loaded by absolute path from System32\Npcap or
// System32 only, never from the DLL search order.

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Supported reports whether this platform has a raw transport.
const Supported = true

// ---- wpcap.dll, by absolute path only ----

type pcapDLL struct {
	once sync.Once
	h    windows.Handle
	err  error
}

func (d *pcapDLL) Load() error {
	d.once.Do(func() { d.h, d.err = loadPcapDLL() })
	return d.err
}

func pcapDLLCandidates(sysDir string) []string {
	d := strings.TrimRight(sysDir, `\/`)
	if d == "" {
		return nil
	}
	return []string{d + `\Npcap\wpcap.dll`, d + `\wpcap.dll`}
}

func loadPcapDLL() (windows.Handle, error) {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return 0, fmt.Errorf("wpcap.dll: system directory: %w", err)
	}
	last := fmt.Errorf("wpcap.dll: Npcap is not installed (looked in %v)", pcapDLLCandidates(sys))
	for _, p := range pcapDLLCandidates(sys) {
		if _, err := os.Stat(p); err != nil {
			continue
		}
		// Packet.dll resolves from the DLL's own folder, anything else from
		// System32: never the application folder or PATH.
		h, err := windows.LoadLibraryEx(p, 0, windows.LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
		if err == nil {
			return h, nil
		}
		last = fmt.Errorf("wpcap.dll: load %s: %w", p, err)
	}
	return 0, last
}

func (d *pcapDLL) NewProc(name string) *pcapProc { return &pcapProc{dll: d, name: name} }

type pcapProc struct {
	dll  *pcapDLL
	name string
	once sync.Once
	addr uintptr
	err  error
}

func (p *pcapProc) Find() error {
	p.once.Do(func() {
		if err := p.dll.Load(); err != nil {
			p.err = err
			return
		}
		p.addr, p.err = windows.GetProcAddress(p.dll.h, p.name)
	})
	return p.err
}

// Call panics when the DLL or the export is missing (callers load first).
func (p *pcapProc) Call(a ...uintptr) (r1, r2 uintptr, lastErr error) {
	if err := p.Find(); err != nil {
		panic(err)
	}
	r1, r2, e := syscall.SyscallN(p.addr, a...)
	return r1, r2, e
}

var (
	wpcap            = &pcapDLL{}
	pcapOpenLive     = wpcap.NewProc("pcap_open_live")
	pcapSendpacket   = wpcap.NewProc("pcap_sendpacket")
	pcapNextEx       = wpcap.NewProc("pcap_next_ex")
	pcapClose        = wpcap.NewProc("pcap_close")
	pcapFindalldevs  = wpcap.NewProc("pcap_findalldevs")
	pcapFreealldevs  = wpcap.NewProc("pcap_freealldevs")
	pcapCompile      = wpcap.NewProc("pcap_compile")
	pcapSetfilter    = wpcap.NewProc("pcap_setfilter")
	pcapFreecode     = wpcap.NewProc("pcap_freecode")
	pcapSetMinToCopy = wpcap.NewProc("pcap_setmintocopy")

	iphlp              = windows.NewLazySystemDLL("iphlpapi.dll") // System32 only
	getBestRoute2      = iphlp.NewProc("GetBestRoute2")
	resolveIpNetEntry2 = iphlp.NewProc("ResolveIpNetEntry2")
)

// pcapIf mirrors struct pcap_if (x64).
type pcapIf struct {
	Next        *pcapIf
	Name        *byte
	Description *byte
	Addresses   uintptr
	Flags       uint32
}

// pcapPkthdr mirrors struct pcap_pkthdr on Windows (32-bit timeval longs).
type pcapPkthdr struct {
	TsSec  int32
	TsUsec int32
	Caplen uint32
	Len    uint32
}

// bpfProgram mirrors struct bpf_program.
type bpfProgram struct {
	bfLen   uint32
	bfInsns uintptr
}

func cstr(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

// openLive opens a non-promiscuous handle with a 1 ms read timeout.
func openLive(dev string) uintptr {
	errbuf := make([]byte, 256)
	devC, err := windows.BytePtrFromString(dev)
	if err != nil {
		return 0
	}
	h, _, _ := pcapOpenLive.Call(uintptr(unsafe.Pointer(devC)), 65536, 0, 1, uintptr(unsafe.Pointer(&errbuf[0])))
	return h
}

// setFilter attaches a capture filter (best effort: Recv filters in Go too).
func setFilter(h uintptr, expr string) {
	fstr, err := windows.BytePtrFromString(expr)
	if err != nil {
		return
	}
	var prog bpfProgram
	if r, _, _ := pcapCompile.Call(h, uintptr(unsafe.Pointer(&prog)), uintptr(unsafe.Pointer(fstr)), 1, 0xffffffff); int32(r) != 0 {
		return
	}
	pcapSetfilter.Call(h, uintptr(unsafe.Pointer(&prog)))
	pcapFreecode.Call(uintptr(unsafe.Pointer(&prog)))
}

// ---- IP Helper ----

// mibIPForwardRow2 is MIB_IPFORWARD_ROW2 (netioapi.h), 104 bytes.
type mibIPForwardRow2 struct {
	InterfaceLuid        uint64
	InterfaceIndex       uint32
	DestinationPrefix    windows.RawSockaddrInet
	DestinationPrefixLen uint8
	_                    [3]byte
	NextHop              windows.RawSockaddrInet
	SitePrefixLength     uint8
	_                    [3]byte
	ValidLifetime        uint32
	PreferredLifetime    uint32
	Metric               uint32
	Protocol             uint32
	Loopback             uint8
	AutoconfigureAddress uint8
	Publish              uint8
	Immortal             uint8
	Age                  uint32
	Origin               uint32
}

var _ [104 - unsafe.Sizeof(mibIPForwardRow2{})]struct{}
var _ [unsafe.Sizeof(mibIPForwardRow2{}) - 104]struct{}

// mibIPNetRow2 is MIB_IPNET_ROW2 (netioapi.h), 88 bytes.
type mibIPNetRow2 struct {
	Address               windows.RawSockaddrInet
	InterfaceIndex        uint32
	InterfaceLuid         uint64
	PhysicalAddress       [32]byte
	PhysicalAddressLength uint32
	State                 uint32
	Flags                 uint8
	_                     [3]byte
	ReachabilityTime      uint32
}

var _ [88 - unsafe.Sizeof(mibIPNetRow2{})]struct{}
var _ [unsafe.Sizeof(mibIPNetRow2{}) - 88]struct{}

const (
	nlnsUnreachable = 0
	nlnsIncomplete  = 1
)

// maxFrame is the largest frame the check injects: Ethernet + 112 bytes.
const maxFrame = 14 + 112

func sockaddr6(ip net.IP, scope uint32) windows.RawSockaddrInet {
	var sa windows.RawSockaddrInet
	s6 := (*windows.RawSockaddrInet6)(unsafe.Pointer(&sa))
	s6.Family = windows.AF_INET6
	copy(s6.Addr[:], ip.To16())
	s6.Scope_id = scope
	return sa
}

func ipOf6(sa *windows.RawSockaddrInet) (net.IP, bool) {
	if sa.Family != windows.AF_INET6 {
		return nil, false
	}
	s6 := (*windows.RawSockaddrInet6)(unsafe.Pointer(sa))
	return net.IP(append([]byte(nil), s6.Addr[:]...)), true
}

// bestRoute6 is GetBestRoute2 for an IPv6 destination.
func bestRoute6(dst net.IP, zone uint32) (v6Route, error) {
	if err := getBestRoute2.Find(); err != nil {
		return v6Route{}, err
	}
	scope := uint32(0)
	if dst.IsLinkLocalUnicast() {
		scope = zone
	}
	dest := sockaddr6(dst, scope)
	var row mibIPForwardRow2
	var bestSrc windows.RawSockaddrInet
	r, _, _ := getBestRoute2.Call(0, uintptr(zone), 0,
		uintptr(unsafe.Pointer(&dest)), 0,
		uintptr(unsafe.Pointer(&row)), uintptr(unsafe.Pointer(&bestSrc)))
	if r != 0 {
		return v6Route{}, fmt.Errorf("GetBestRoute2(%s%%%d) failed (%d)", dst, zone, r)
	}
	nh, ok := ipOf6(&row.NextHop)
	if !ok {
		return v6Route{}, fmt.Errorf("GetBestRoute2(%s): next hop family %d", dst, row.NextHop.Family)
	}
	src, ok := ipOf6(&bestSrc)
	if !ok {
		return v6Route{}, fmt.Errorf("GetBestRoute2(%s): source family %d", dst, bestSrc.Family)
	}
	return v6Route{ifIndex: row.InterfaceIndex, nextHop: nh, src: src}, nil
}

// adapters6 lists the adapters with their IPv6 interface index, GUID name,
// MAC and unicast addresses.
func adapters6() ([]v6Adapter, error) {
	var size uint32 = 16 << 10
	for i := 0; i < 3; i++ {
		buf := make([]byte, size)
		aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, 0, 0, aa, &size)
		if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var out []v6Adapter
		for ; aa != nil; aa = aa.Next {
			a := v6Adapter{
				ifIndex: aa.Ipv6IfIndex,
				guid:    windows.BytePtrToString(aa.AdapterName),
				mac:     net.HardwareAddr(append([]byte(nil), aa.PhysicalAddress[:aa.PhysicalAddressLength]...)),
			}
			for ua := aa.FirstUnicastAddress; ua != nil; ua = ua.Next {
				if ip := ua.Address.IP(); ip != nil {
					a.addrs = append(a.addrs, ip)
				}
			}
			out = append(out, a)
		}
		return out, nil
	}
	return nil, errors.New("GetAdaptersAddresses: buffer keeps growing")
}

// pcapDevices lists Npcap's device names.
func pcapDevices() ([]string, error) {
	if err := wpcap.Load(); err != nil {
		return nil, err
	}
	// The list lives in memory Npcap allocated (not the Go heap): it is read
	// through typed pointers the DLL wrote, never by converting integers.
	var alldevs *pcapIf
	errbuf := make([]byte, 256)
	r, _, _ := pcapFindalldevs.Call(uintptr(unsafe.Pointer(&alldevs)), uintptr(unsafe.Pointer(&errbuf[0])))
	if int32(r) != 0 || alldevs == nil {
		return nil, fmt.Errorf("pcap_findalldevs failed: %s", cstr(errbuf))
	}
	defer pcapFreealldevs.Call(uintptr(unsafe.Pointer(alldevs)))
	var out []string
	for dev := alldevs; dev != nil; dev = dev.Next {
		out = append(out, windows.BytePtrToString(dev.Name))
	}
	return out, nil
}

func windowsEgress(dst net.IP, zone uint32) (v6Egress, error) {
	if err := checkZone(dst, zone); err != nil {
		return v6Egress{}, err
	}
	r, err := bestRoute6(dst, zone)
	if err != nil {
		return v6Egress{}, err
	}
	ads, err := adapters6()
	if err != nil {
		return v6Egress{}, err
	}
	devs, err := pcapDevices()
	if err != nil {
		return v6Egress{}, fmt.Errorf("Npcap: %w", err)
	}
	return selectIPv6Egress(dst, zone, r, ads, devs)
}

// resolveNeighbor6 resolves the next hop's MAC (ResolveIpNetEntry2: the
// stack solicits it with ordinary neighbour discovery when not cached).
func resolveNeighbor6(ifIndex uint32, hop net.IP) (net.HardwareAddr, error) {
	if err := resolveIpNetEntry2.Find(); err != nil {
		return nil, err
	}
	var row mibIPNetRow2
	scope := uint32(0)
	if hop.IsLinkLocalUnicast() {
		scope = ifIndex
	}
	row.Address = sockaddr6(hop, scope)
	row.InterfaceIndex = ifIndex
	r, _, _ := resolveIpNetEntry2.Call(uintptr(unsafe.Pointer(&row)), 0)
	if r != 0 {
		return nil, fmt.Errorf("ResolveIpNetEntry2(%s%%%d) failed (%d): neighbour not resolved", hop, ifIndex, r)
	}
	if row.PhysicalAddressLength != 6 || row.State == nlnsUnreachable || row.State == nlnsIncomplete {
		return nil, fmt.Errorf("neighbour %s%%%d not resolved (state %d)", hop, ifIndex, row.State)
	}
	return net.HardwareAddr(append([]byte(nil), row.PhysicalAddress[:6]...)), nil
}

type npcapTransport struct {
	dst      net.IP
	srcMAC   net.HardwareAddr
	dstMAC   net.HardwareAddr
	hTx, hRx uintptr
}

// SendPacket injects one IPv6 packet as an Ethernet frame to the next hop.
func (t *npcapTransport) SendPacket(pkt []byte) error {
	if len(pkt) < ipv6HeaderLen || !net.IP(pkt[24:40]).Equal(t.dst) {
		return errors.New("nfreasm6: packet destination differs from the transport destination")
	}
	frame := make([]byte, 0, 14+len(pkt))
	frame = append(frame, t.dstMAC...)
	frame = append(frame, t.srcMAC...)
	frame = append(frame, 0x86, 0xdd)
	frame = append(frame, pkt...)
	if len(frame) > maxFrame {
		return fmt.Errorf("nfreasm6: %d-byte frame exceeds the %d-byte budget", len(frame), maxFrame)
	}
	if r, _, _ := pcapSendpacket.Call(t.hTx, uintptr(unsafe.Pointer(&frame[0])), uintptr(len(frame))); int32(r) != 0 {
		return errors.New("pcap_sendpacket failed")
	}
	return nil
}

// Recv returns the next IPv6 frame of the device: from our MAC = Outgoing,
// to our MAC = a reply.
func (t *npcapTransport) Recv(deadline time.Time) (Packet, error) {
	errs := 0
	for time.Now().Before(deadline) {
		var hdr *pcapPkthdr // both point into Npcap's buffer, valid until the next call
		var data *byte
		r, _, _ := pcapNextEx.Call(t.hRx, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data)))
		switch int32(r) {
		case 1:
		case 0:
			continue
		default:
			if errs++; errs > 50 {
				return Packet{}, errors.New("pcap_next_ex failed")
			}
			time.Sleep(5 * time.Millisecond)
			continue
		}
		if hdr == nil || data == nil {
			continue
		}
		n := int(hdr.Caplen)
		if n < 14+ipv6HeaderLen || n > 65536 {
			continue
		}
		pk, ok := decodeFrame(unsafe.Slice(data, n), t.srcMAC) // decodeFrame copies
		if !ok {
			continue
		}
		pk.At = time.Now()
		return pk, nil
	}
	return Packet{}, ErrTimeout
}

// SeesOutgoing: the capture handle sees the frames the inject handle sent
// (Npcap loops injected frames back to other handles on the same device).
func (t *npcapTransport) SeesOutgoing() bool { return true }

func (t *npcapTransport) close() {
	pcapClose.Call(t.hTx)
	pcapClose.Call(t.hRx)
}

// Open opens the Npcap transport towards dst (egress from GetBestRoute2,
// next-hop MAC from the neighbour cache) and returns it with the route's
// source address and a close function. Needs Npcap and Administrator.
func Open(dst net.IP, zone uint32) (Transport, net.IP, func(), error) {
	if err := wpcap.Load(); err != nil {
		return nil, nil, nil, fmt.Errorf("Npcap: %w", err)
	}
	eg, err := windowsEgress(dst, zone)
	if err != nil {
		return nil, nil, nil, err
	}
	mac, err := resolveNeighbor6(eg.ifIndex, eg.nextHop)
	if err != nil {
		return nil, nil, nil, err
	}
	hRx := openLive(eg.device)
	if hRx == 0 {
		return nil, nil, nil, fmt.Errorf("pcap_open_live(%s) failed for capture (run as Administrator?)", eg.device)
	}
	pcapSetMinToCopy.Call(hRx, 0)
	setFilter(hRx, "ip6")
	hTx := openLive(eg.device)
	if hTx == 0 {
		pcapClose.Call(hRx)
		return nil, nil, nil, fmt.Errorf("pcap_open_live(%s) failed for inject", eg.device)
	}
	t := &npcapTransport{dst: dst, srcMAC: eg.srcMAC, dstMAC: mac, hTx: hTx, hRx: hRx}
	return t, eg.src, t.close, nil
}

// Egress describes the egress a run would use, without sending anything.
func Egress(dst net.IP, zone uint32) (string, error) {
	eg, err := windowsEgress(dst, zone)
	if err != nil {
		return "", err
	}
	return eg.String() + " (Npcap layer 2)", nil
}
