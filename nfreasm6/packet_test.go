// Copyright 2026 Safebyte Consulting S.R.L.
// SPDX-License-Identifier: Apache-2.0

package nfreasm6

import (
	"encoding/binary"
	"net"
	"testing"
)

var (
	tSrc = net.ParseIP("fd00:1::1")
	tDst = net.ParseIP("fd00:1::2")
)

func testPlan() *Plan {
	p := NewPlan(tSrc, tDst)
	return p
}

// The probe's checksum is steered to 0x0100 and is still the CORRECT ICMPv6
// checksum (a fixed kernel must accept and answer the echo), for many runs.
func TestProbeChecksumSteeredAndValid(t *testing.T) {
	for i := 0; i < 2000; i++ {
		p := testPlan()
		pk, err := p.Packets(ArmProbe)
		if err != nil {
			t.Fatal(err)
		}
		echo := append(append([]byte{}, pk[0][ipv6HeaderLen+destOptsLen+fragHdrLen:]...), pk[1][ipv6HeaderLen+destOptsLen+fragHdrLen:]...)
		if len(echo) != echoLen {
			t.Fatalf("echo len %d", len(echo))
		}
		if got := binary.BigEndian.Uint16(echo[2:]); got != probeChecksum {
			t.Fatalf("checksum %#04x, want %#04x", got, probeChecksum)
		}
		if !ICMPChecksumOK(tSrc, tDst, echo) {
			t.Fatal("steered checksum is not a valid ICMPv6 checksum")
		}
		for _, a := range []Arm{ArmPlain, ArmDestOpts, ArmFrag} {
			pk, _ := p.Packets(a)
			var m []byte
			for _, x := range pk {
				m = append(m, x[firstPayloadOffset(x):]...)
			}
			if !ICMPChecksumOK(tSrc, tDst, m) {
				t.Fatalf("%s: bad checksum", a)
			}
		}
	}
}

func firstPayloadOffset(b []byte) int {
	nh, off := b[6], ipv6HeaderLen
	for {
		switch nh {
		case nhDestOpts:
			nh, off = b[off], off+destOptsLen
		case nhFragment:
			nh, off = b[off], off+fragHdrLen
		default:
			return off
		}
	}
}

// parseTLVLikeLinux is ip6_parse_tlv() for a Destination Options header
// (Linux net/ipv6/exthdrs.c): Pad1/PadN with at most 7 padding bytes and
// zero PadN payload; unknown options act by their two high bits.
func parseTLVLikeLinux(h []byte) bool {
	off, n, pad := 2, (int(h[1])+1)*8, 0
	if n > len(h) {
		return false
	}
	for off < n {
		switch h[off] {
		case 0:
			pad++
			if pad > 7 {
				return false
			}
			off++
			continue
		case 1:
			if off+1 >= n {
				return false
			}
			l := int(h[off+1]) + 2
			if off+l > n {
				return false
			}
			pad += l
			if pad > 7 {
				return false
			}
			for i := 2; i < l; i++ {
				if h[off+i] != 0 {
					return false
				}
			}
			off += l
			continue
		}
		return false // any non-padding option: not what the probe relies on
	}
	return true
}

// On a vulnerable kernel the ICMPv6 header of the probe is parsed as a
// Destination Options header: next header 128 (no such protocol -> Parameter
// Problem code 1), length 8, options = valid padding only. This is what makes
// the vulnerable answer deterministic (not a drop).
func TestProbeICMPHeaderIsValidPaddingAsDestOpts(t *testing.T) {
	p := testPlan()
	pk, _ := p.Packets(ArmProbe)
	icmp := pk[0][ipv6HeaderLen+destOptsLen+fragHdrLen:]
	if icmp[0] != icmpEchoRequest || icmp[1] != 0 {
		t.Fatalf("type/code %d/%d", icmp[0], icmp[1])
	}
	if !parseTLVLikeLinux(icmp[:8]) {
		t.Fatalf("probe ICMPv6 header %x is not valid padding when read as TLVs", icmp[:8])
	}
	// The controls are NOT built that way (their header is not padding), so
	// they never depend on the bug.
	if !parseTLVLikeLinux(destOpts(nhICMPv6)) {
		t.Fatal("our own Destination Options header must be valid padding")
	}
}

func TestPacketLayoutAndBudget(t *testing.T) {
	p := testPlan()
	total := 0
	for a := Arm(0); a < numArms; a++ {
		pk, err := p.Packets(a)
		if err != nil {
			t.Fatal(err)
		}
		total += len(pk)
		for _, b := range pk {
			if len(b) > 112 {
				t.Fatalf("%s: %d-byte packet", a, len(b))
			}
			if b[7] != HopLimit || binary.BigEndian.Uint16(b[4:]) != uint16(len(b)-ipv6HeaderLen) {
				t.Fatalf("%s: bad header", a)
			}
		}
	}
	if total+2 != MaxPackets { // + one probe resend
		t.Fatalf("packet budget %d+2 != MaxPackets %d", total, MaxPackets)
	}
	pk, _ := p.Packets(ArmProbe)
	for i, b := range pk {
		if b[6] != nhDestOpts || b[ipv6HeaderLen] != nhFragment || b[ipv6HeaderLen+destOptsLen] != nhICMPv6 {
			t.Fatalf("probe fragment %d: header chain %d/%d/%d", i, b[6], b[ipv6HeaderLen], b[ipv6HeaderLen+destOptsLen])
		}
		fo := binary.BigEndian.Uint16(b[ipv6HeaderLen+destOptsLen+2:])
		if want := uint16(i*fragSplit/8)<<3 | map[bool]uint16{true: 1}[i == 0]; fo != want {
			t.Fatalf("fragment %d offset field %#x want %#x", i, fo, want)
		}
	}
	if _, err := (&Plan{Src: net.ParseIP("10.0.0.1"), Dst: tDst}).Packets(ArmPlain); err == nil {
		t.Fatal("IPv4 source accepted")
	}
}
