//go:build linux

// Copyright 2026 Safebyte Consulting S.R.L.
// SPDX-License-Identifier: Apache-2.0

package nfreasm6

import (
	"errors"
	"fmt"
	"net"
	"time"

	"golang.org/x/sys/unix"
)

// Supported reports whether this platform has a raw transport.
const Supported = true

// RawTransport sends with an IPPROTO_RAW IPv6 socket (the packet goes out as
// built: IPV6_HDRINCL is implied) and reads every IPv6 packet of the egress
// interface — incoming AND this host's own outgoing — on an AF_PACKET socket,
// so a probe the local netfilter rewrote is detected (Observation.WireMismatch).
// Needs CAP_NET_RAW.
type RawTransport struct {
	dst     net.IP
	sendFD  int
	recvFD  int
	ifIndex int
}

// OpenRaw opens the transport towards dst on interface ifIndex.
func OpenRaw(dst net.IP, ifIndex int) (*RawTransport, error) {
	if dst.To4() != nil || dst.To16() == nil {
		return nil, errors.New("nfreasm6: destination is not an IPv6 address")
	}
	s, err := unix.Socket(unix.AF_INET6, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_RAW)
	if err != nil {
		return nil, fmt.Errorf("raw IPv6 socket: %w", err)
	}
	// ETH_P_ALL: the kernel hands a host's OWN outgoing packets only to
	// ETH_P_ALL taps (dev_queue_xmit_nit); a protocol-bound socket sees RX only.
	r, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		unix.Close(s)
		return nil, fmt.Errorf("packet socket: %w", err)
	}
	// Keep only IPv6 whose first header is ICMPv6 / Destination Options /
	// Fragment.
	prog := []unix.SockFilter{
		{Code: 0x28, K: 0xfffff000},           // ldh [SKF_AD_OFF+SKF_AD_PROTOCOL]
		{Code: 0x15, Jt: 0, Jf: 4, K: 0x86dd}, // jeq #ETH_P_IPV6 else drop
		{Code: 0x30, K: 6},                    // ldb [6]
		{Code: 0x15, Jt: 3, Jf: 0, K: 58},     // jeq #58
		{Code: 0x15, Jt: 2, Jf: 0, K: 60},     // jeq #60
		{Code: 0x15, Jt: 1, Jf: 0, K: 44},     // jeq #44
		{Code: 0x06, K: 0},                    // ret #0
		{Code: 0x06, K: 0xffff},               // ret #65535
	}
	fp := unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
	if err := unix.SetsockoptSockFprog(r, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &fp); err != nil {
		unix.Close(s)
		unix.Close(r)
		return nil, fmt.Errorf("packet filter: %w", err)
	}
	if err := unix.Bind(r, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: ifIndex}); err != nil {
		unix.Close(s)
		unix.Close(r)
		return nil, fmt.Errorf("bind packet socket: %w", err)
	}
	t := &RawTransport{dst: dst, sendFD: s, recvFD: r, ifIndex: ifIndex}
	t.drain()
	return t, nil
}

// drain drops what the packet socket queued between socket() and bind().
func (t *RawTransport) drain() {
	buf := make([]byte, 2048)
	for {
		n, _, err := unix.Recvfrom(t.recvFD, buf, unix.MSG_DONTWAIT)
		if err != nil || n < 0 {
			return
		}
	}
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// Close releases both sockets.
func (t *RawTransport) Close() {
	unix.Close(t.sendFD)
	unix.Close(t.recvFD)
}

// SeesOutgoing is true: the AF_PACKET socket sees this host's own packets.
func (t *RawTransport) SeesOutgoing() bool { return true }

// SendPacket writes one IPv6 packet; the destination must be the transport's.
func (t *RawTransport) SendPacket(pkt []byte) error {
	if len(pkt) < ipv6HeaderLen || !net.IP(pkt[24:40]).Equal(t.dst) {
		return errors.New("nfreasm6: packet destination differs from the transport destination")
	}
	sa := &unix.SockaddrInet6{}
	copy(sa.Addr[:], t.dst.To16())
	if t.dst.IsLinkLocalUnicast() {
		sa.ZoneId = uint32(t.ifIndex)
	}
	return unix.Sendto(t.sendFD, pkt, 0, sa)
}

// Recv returns the next IPv6 packet of the interface or ErrTimeout.
func (t *RawTransport) Recv(deadline time.Time) (Packet, error) {
	buf := make([]byte, 2048)
	for {
		ms := int(time.Until(deadline) / time.Millisecond)
		if ms <= 0 {
			return Packet{}, ErrTimeout
		}
		fds := []unix.PollFd{{Fd: int32(t.recvFD), Events: unix.POLLIN}}
		n, err := unix.Poll(fds, ms)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return Packet{}, err
		}
		if n == 0 {
			return Packet{}, ErrTimeout
		}
		k, from, err := unix.Recvfrom(t.recvFD, buf, unix.MSG_DONTWAIT)
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return Packet{}, err
		}
		ll, _ := from.(*unix.SockaddrLinklayer)
		if ll == nil || ll.Protocol != htons(unix.ETH_P_IPV6) {
			continue
		}
		out := ll.Pkttype == unix.PACKET_OUTGOING
		return Packet{At: time.Now(), Outgoing: out, Data: append([]byte(nil), buf[:k]...)}, nil
	}
}

// InterfaceOf returns the index of the interface holding the local address src.
func InterfaceOf(src net.IP) (int, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return 0, err
	}
	for _, ifc := range ifs {
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.Equal(src) {
				return ifc.Index, nil
			}
		}
	}
	return 0, fmt.Errorf("nfreasm6: no interface holds %s", src)
}
