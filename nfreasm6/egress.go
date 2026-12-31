// Copyright 2026 Safebyte Consulting S.R.L.
// SPDX-License-Identifier: Apache-2.0

package nfreasm6

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
)

// Egress selection for a layer-2 transport (Windows / Npcap) and the frame
// decoder. Platform-neutral so both are unit-tested on every OS. The
// interface, the source and the next hop come ONLY from the route the OS
// stack picks for the destination; there is no "default" or "first" adapter.
// A dual-homed host (two links, each with its own fe80::/64) would otherwise
// inject the probe on the wrong link.

// ErrEgressDisagree: the route lookup, the adapter table and the capture
// devices do not describe one consistent egress (the run is refused).
var ErrEgressDisagree = errors.New("route lookup and capture adapter disagree")

// checkZone refuses a link-local destination without a zone.
func checkZone(dst net.IP, zone uint32) error {
	if dst == nil || dst.To4() != nil || dst.To16() == nil {
		return errors.New("not an IPv6 destination")
	}
	if dst.IsLinkLocalUnicast() && zone == 0 {
		return fmt.Errorf("%s: a link-local destination needs a zone (fe80::1%%eth0)", dst)
	}
	return nil
}

// v6Route is the OS route for one destination.
type v6Route struct {
	ifIndex uint32
	nextHop net.IP // :: = on-link
	src     net.IP // the source address the stack picks for this route
}

// v6Adapter is one OS network adapter.
type v6Adapter struct {
	ifIndex uint32 // IPv6 interface index
	guid    string // adapter name, "{GUID}"
	mac     net.HardwareAddr
	addrs   []net.IP // unicast addresses (IPv4 and IPv6)
}

// v6Egress is the selected egress.
type v6Egress struct {
	device  string // the capture device name (\Device\NPF_{GUID})
	ifIndex uint32
	src     net.IP
	srcMAC  net.HardwareAddr
	nextHop net.IP // the neighbour whose MAC the frame is addressed to
}

func (e v6Egress) String() string {
	return fmt.Sprintf("ifIndex %d device %s src %s mac %s next-hop %s", e.ifIndex, e.device, e.src, e.srcMAC, e.nextHop)
}

// selectIPv6Egress decides the egress for dst from the route, the adapter
// table and the capture devices. zone is the destination's scope (interface
// index of a link-local address, 0 otherwise). Every inconsistency refuses
// (fail closed): no adapter or several for the route's interface, a route
// source the adapter does not hold, no or several capture devices for the
// adapter, a link-local zone the route does not follow, a non-Ethernet MAC.
func selectIPv6Egress(dst net.IP, zone uint32, r v6Route, ads []v6Adapter, devices []string) (v6Egress, error) {
	var e v6Egress
	if err := checkZone(dst, zone); err != nil {
		return e, err
	}
	if dst.IsLinkLocalUnicast() && r.ifIndex != zone {
		return e, fmt.Errorf("%w: link-local zone %d but the route uses interface %d", ErrEgressDisagree, zone, r.ifIndex)
	}
	if r.ifIndex == 0 || r.src == nil || r.src.To4() != nil {
		return e, fmt.Errorf("%w: incomplete route (interface %d, source %v)", ErrEgressDisagree, r.ifIndex, r.src)
	}
	var ad *v6Adapter
	for i := range ads {
		if ads[i].ifIndex == r.ifIndex {
			if ad != nil {
				return e, fmt.Errorf("%w: two adapters claim interface %d", ErrEgressDisagree, r.ifIndex)
			}
			ad = &ads[i]
		}
	}
	if ad == nil {
		return e, fmt.Errorf("%w: no adapter for route interface %d", ErrEgressDisagree, r.ifIndex)
	}
	holds := false
	for _, a := range ad.addrs {
		if a.Equal(r.src) {
			holds = true
		}
	}
	if !holds {
		return e, fmt.Errorf("%w: route source %s is not an address of adapter %s (interface %d)", ErrEgressDisagree, r.src, ad.guid, ad.ifIndex)
	}
	if len(ad.mac) != 6 {
		return e, fmt.Errorf("adapter %s has no Ethernet address", ad.guid)
	}
	guid := strings.ToUpper(strings.Trim(ad.guid, "{}"))
	if guid == "" {
		return e, fmt.Errorf("%w: adapter for interface %d has no name", ErrEgressDisagree, r.ifIndex)
	}
	dev := ""
	for _, d := range devices {
		if strings.Contains(strings.ToUpper(d), "{"+guid+"}") {
			if dev != "" {
				return e, fmt.Errorf("%w: two capture devices for adapter {%s}", ErrEgressDisagree, guid)
			}
			dev = d
		}
	}
	if dev == "" {
		return e, fmt.Errorf("%w: no capture device for adapter {%s} (interface %d)", ErrEgressDisagree, guid, r.ifIndex)
	}
	hop := dst
	if r.nextHop != nil && !r.nextHop.IsUnspecified() {
		hop = r.nextHop
	}
	return v6Egress{device: dev, ifIndex: r.ifIndex, src: r.src, srcMAC: ad.mac, nextHop: hop}, nil
}

// decodeFrame turns one captured Ethernet frame into a Packet (IPv6 header
// first). A frame FROM our MAC is Outgoing (our injected packet or the
// stack's own traffic, sorted by Run); a frame TO our MAC is a reply;
// anything else (other hosts' traffic, multicast, non-IPv6, a VLAN tag we
// did not send with) is dropped.
func decodeFrame(f []byte, ours net.HardwareAddr) (Packet, bool) {
	if len(f) < 14+ipv6HeaderLen || len(ours) != 6 {
		return Packet{}, false
	}
	if binary.BigEndian.Uint16(f[12:14]) != 0x86dd {
		return Packet{}, false
	}
	dstMAC, srcMAC := f[0:6], f[6:12]
	ip := f[14:]
	if ip[0]>>4 != 6 {
		return Packet{}, false
	}
	switch {
	case bytes.Equal(srcMAC, ours):
		return Packet{Outgoing: true, Data: append([]byte(nil), ip...)}, true
	case bytes.Equal(dstMAC, ours):
		return Packet{Data: append([]byte(nil), ip...)}, true
	}
	return Packet{}, false
}
