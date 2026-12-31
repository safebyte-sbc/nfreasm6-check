// Copyright 2026 Safebyte Consulting S.R.L.
// SPDX-License-Identifier: Apache-2.0

package nfreasm6

import (
	"errors"
	"net"
	"strings"
	"testing"
)

// A dual-homed Windows host: leg A (ifIndex 13, default route) and leg B
// (ifIndex 6), each with its own fe80::/64. A probe for a host on leg B must
// leave on leg B's capture device; the "default" adapter (leg A) must never
// be picked. Documentation addresses and locally administered MACs only.
var (
	legA = v6Adapter{ifIndex: 13, guid: "{AAAAAAAA-1111-2222-3333-444444444444}",
		mac:   net.HardwareAddr{0x02, 0, 0, 0, 0x0a, 0x01},
		addrs: []net.IP{net.ParseIP("192.0.2.10"), net.ParseIP("fe80::a:1")}}
	legB = v6Adapter{ifIndex: 6, guid: "{BBBBBBBB-5555-6666-7777-888888888888}",
		mac:   net.HardwareAddr{0x02, 0, 0, 0, 0x0b, 0x01},
		addrs: []net.IP{net.ParseIP("198.51.100.10"), net.ParseIP("fe80::b:1")}}
	devs = []string{
		`\Device\NPF_Loopback`,
		`\Device\NPF_{AAAAAAAA-1111-2222-3333-444444444444}`,
		`\Device\NPF_{BBBBBBBB-5555-6666-7777-888888888888}`,
	}
	targetB = net.ParseIP("fe80::b:2")
)

func TestSelectIPv6EgressFollowsTheRouteNotTheDefaultAdapter(t *testing.T) {
	// leg A is listed first and holds the default route: a naive "first /
	// default adapter" choice would inject the leg-B probe on leg A.
	ads := []v6Adapter{legA, legB}
	r := v6Route{ifIndex: 6, nextHop: net.IPv6unspecified, src: legB.addrs[1]}
	e, err := selectIPv6Egress(targetB, 6, r, ads, devs)
	if err != nil {
		t.Fatal(err)
	}
	if e.ifIndex != 6 || !strings.Contains(e.device, "BBBBBBBB") || e.srcMAC.String() != legB.mac.String() || !e.src.Equal(legB.addrs[1]) || !e.nextHop.Equal(targetB) {
		t.Fatalf("leg-B target left via %s", e)
	}
	// the same address in leg A's zone is a different neighbour: leg A
	rA := v6Route{ifIndex: 13, nextHop: net.IPv6unspecified, src: legA.addrs[1]}
	e, err = selectIPv6Egress(targetB, 13, rA, ads, devs)
	if err != nil || !strings.Contains(e.device, "AAAAAAAA") {
		t.Fatalf("zone 13: %v %v", e, err)
	}
	// routed (global) target: the next hop is the route's gateway
	g := net.ParseIP("2001:db8::5")
	rg := v6Route{ifIndex: 6, nextHop: net.ParseIP("fe80::1"), src: legB.addrs[1]}
	if e, err = selectIPv6Egress(g, 0, rg, ads, devs); err != nil || !e.nextHop.Equal(net.ParseIP("fe80::1")) {
		t.Fatalf("routed: %v %v", e, err)
	}
}

func TestSelectIPv6EgressRefusesDisagreement(t *testing.T) {
	ads := []v6Adapter{legA, legB}
	cases := []struct {
		name string
		zone uint32
		r    v6Route
		ads  []v6Adapter
		devs []string
	}{
		{"route says leg B but the source is leg A's", 6, v6Route{ifIndex: 6, src: legA.addrs[1]}, ads, devs},
		{"zone leg B but the route leaves on leg A", 6, v6Route{ifIndex: 13, src: legA.addrs[1]}, ads, devs},
		{"no capture device for the route's adapter", 6, v6Route{ifIndex: 6, src: legB.addrs[1]}, ads, devs[:2]},
		{"two capture devices for one adapter", 6, v6Route{ifIndex: 6, src: legB.addrs[1]}, ads, append(append([]string{}, devs...), `\Device\NPF_{BBBBBBBB-5555-6666-7777-888888888888}_dup`)},
		{"no adapter for the route interface", 6, v6Route{ifIndex: 6, src: legB.addrs[1]}, []v6Adapter{legA}, devs},
		{"two adapters claim one interface", 6, v6Route{ifIndex: 6, src: legB.addrs[1]}, []v6Adapter{legA, legB, legB}, devs},
		{"incomplete route", 6, v6Route{ifIndex: 6}, ads, devs},
	}
	for _, c := range cases {
		if _, err := selectIPv6Egress(targetB, c.zone, c.r, c.ads, c.devs); err == nil || !errors.Is(err, ErrEgressDisagree) {
			t.Errorf("%s: %v (want a disagreement refusal)", c.name, err)
		}
	}
	if _, err := selectIPv6Egress(targetB, 0, v6Route{ifIndex: 6, src: legB.addrs[1]}, ads, devs); err == nil {
		t.Error("link-local without zone accepted")
	}
	noMAC := legB
	noMAC.mac = nil
	if _, err := selectIPv6Egress(targetB, 6, v6Route{ifIndex: 6, src: legB.addrs[1]}, []v6Adapter{legA, noMAC}, devs); err == nil {
		t.Error("adapter without an Ethernet address accepted")
	}
}

func TestDecodeFrame(t *testing.T) {
	ours := legB.mac
	peer := net.HardwareAddr{2, 0, 0, 0, 0, 9}
	ip := make([]byte, 40)
	ip[0] = 0x60
	frame := func(dst, src net.HardwareAddr, et uint16) []byte {
		f := append(append(append([]byte{}, dst...), src...), byte(et>>8), byte(et))
		return append(f, ip...)
	}
	if p, ok := decodeFrame(frame(peer, ours, 0x86dd), ours); !ok || !p.Outgoing {
		t.Fatal("our injected frame not seen as outgoing")
	}
	if p, ok := decodeFrame(frame(ours, peer, 0x86dd), ours); !ok || p.Outgoing || len(p.Data) != 40 {
		t.Fatal("reply not decoded")
	}
	for name, f := range map[string][]byte{
		"other host's traffic": frame(peer, net.HardwareAddr{2, 0, 0, 0, 0, 8}, 0x86dd),
		"IPv4":                 frame(ours, peer, 0x0800),
		"VLAN tag":             frame(ours, peer, 0x8100),
		"short":                frame(ours, peer, 0x86dd)[:30],
	} {
		if _, ok := decodeFrame(f, ours); ok {
			t.Errorf("%s accepted", name)
		}
	}
}
