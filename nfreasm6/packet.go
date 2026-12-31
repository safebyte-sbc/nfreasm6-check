// Copyright 2026 Safebyte Consulting S.R.L.
// SPDX-License-Identifier: Apache-2.0

// Package nfreasm6 is a self-contained, read-only remote check for
// CVE-2026-157642 (Linux netfilter nf_conntrack_reasm: nf_ct_frag6_reasm()
// reset the transport header to the fragment header).
//
// The package imports only the Go standard library and golang.org/x/sys (for
// the raw transports: Linux raw sockets, Windows Npcap). Packet building and
// the decision are pure; I/O sits behind Transport.
//
// # What the bug does to a locally delivered packet
//
// nf_ct_frag6_gather() (the conntrack IPv6 defrag hook, PREROUTING) set
// skb->transport_header to the Fragment header, and nf_ct_frag6_reasm()
// finished with skb_reset_transport_header(), i.e. the transport header
// pointed at the first byte AFTER the removed Fragment header. When an IPv6
// extension header precedes the Fragment header, ip6_protocol_deliver_rcu()
// reads the next header from that preceding header (Destination Options, 60)
// but hands ipv6_destopt_rcv() a transport header that already points at the
// upper-layer header. The ICMPv6 header is then parsed as a Destination
// Options header: its type byte (128) becomes the "next header", its code
// byte (0) the length, and the checksum/identifier/sequence bytes the TLV
// options. The fixed kernel leaves the transport header where ip6_rcv_core()
// put it (on the Destination Options header) and only shifts it by the 8
// removed bytes.
//
// # The observable difference (lab-proven, see the tests and the lab notes)
//
// The probe is an ICMPv6 Echo Request carried as IPv6 | DestOpts(PadN) |
// Fragment | ICMPv6, in two fragments. Its checksum is steered to 0x0100 and
// its identifier is 0x0102, sequence 0: read as TLV options these six bytes
// are PadN(len 0) + PadN(len 2, zero payload) — valid padding — so a
// vulnerable kernel accepts the bogus header and resubmits protocol 128,
// which does not exist, and answers ICMPv6 Parameter Problem code 1
// (unrecognized Next Header) with pointer 48 — the offset of the ICMPv6
// TYPE byte in the reassembled packet, a byte no correct parser treats as a
// next-header field. A fixed kernel (or one without conntrack defrag)
// answers the Echo Request.
//
// Three controls bound the claim: an unfragmented echo (IPv6 path), the same
// fragmented echo without the extension header (fragments pass), and an
// unfragmented echo with the same Destination Options header (the extension
// header passes). Nothing here can crash, corrupt or leak: the vulnerable
// path is ordinary bounds-checked TLV parsing on a small reassembled packet,
// and the reassembly queue completes (both fragments are always sent).
package nfreasm6

import (
	"encoding/binary"
	"errors"
	"net"
)

// Arm names one packet kind of the check.
type Arm int

const (
	ArmPlain    Arm = iota // C1: unfragmented echo
	ArmDestOpts            // C3: unfragmented echo behind Destination Options
	ArmFrag                // C2: fragmented echo, no extension header
	ArmProbe               // P: Destination Options BEFORE the Fragment header
	numArms
)

func (a Arm) String() string {
	switch a {
	case ArmPlain:
		return "control-plain-echo"
	case ArmDestOpts:
		return "control-destopts-echo"
	case ArmFrag:
		return "control-fragmented-echo"
	case ArmProbe:
		return "probe-destopts-before-fragment"
	}
	return "unknown"
}

const (
	nhDestOpts = 60
	nhFragment = 44
	nhICMPv6   = 58

	ipv6HeaderLen = 40
	destOptsLen   = 8
	fragHdrLen    = 8

	// HopLimit of every packet we send.
	HopLimit = 64

	icmpEchoRequest = 128
	icmpEchoReply   = 129
	icmpParamProb   = 4
	icmpDestUnreach = 1
	icmpTooBig      = 2
	icmpTimeExceed  = 3

	// Echo: 8-byte ICMPv6 header + 56 data bytes; two 32-byte fragments.
	echoLen      = 64
	fragSplit    = 32
	markerLen    = 16
	compensateAt = 8 + markerLen // offset of the checksum-steering word in the ICMPv6 message

	// The probe's ICMPv6 checksum/identifier/sequence, read as Destination
	// Options TLVs by a vulnerable kernel: PadN len 0, PadN len 2 + 00 00.
	probeChecksum = 0x0100
	probeIdent    = 0x0102
	probeSeq      = 0x0000

	// VulnerablePointer is the Parameter Problem pointer a vulnerable kernel
	// reports: 40 (IPv6) + 8 (DestOpts) = the ICMPv6 type byte.
	VulnerablePointer = ipv6HeaderLen + destOptsLen
)

// Plan is one run's packet set. Marker is the 16-byte run token carried in
// every echo's data (it makes every reply attributable to this run and arm).
type Plan struct {
	Src, Dst net.IP
	Marker   [markerLen]byte
	Ident    uint16    // identifier of the control echoes
	FragID   [2]uint32 // fragment identifications: ArmFrag, ArmProbe
}

// markerFor returns the marker of one arm: the run token with the arm in its
// last byte (so a reply quotes exactly one arm).
func (p *Plan) markerFor(a Arm) [markerLen]byte {
	m := p.Marker
	m[markerLen-1] = byte(0xA0 | int(a))
	return m
}

// Packets returns the complete IPv6 packets (header included) of one arm,
// in send order.
func (p *Plan) Packets(a Arm) ([][]byte, error) {
	src, dst := p.Src.To16(), p.Dst.To16()
	if src == nil || dst == nil || p.Src.To4() != nil || p.Dst.To4() != nil {
		return nil, errors.New("nfreasm6: source and destination must be IPv6 addresses")
	}
	echo := p.echo(a)
	if echo == nil {
		return nil, errors.New("nfreasm6: cannot build the echo (probe checksum not steerable)")
	}
	switch a {
	case ArmPlain:
		return [][]byte{ipv6(src, dst, nhICMPv6, echo)}, nil
	case ArmDestOpts:
		return [][]byte{ipv6(src, dst, nhDestOpts, append(destOpts(nhICMPv6), echo...))}, nil
	case ArmFrag:
		f1 := append(fragHdr(nhICMPv6, 0, true, p.FragID[0]), echo[:fragSplit]...)
		f2 := append(fragHdr(nhICMPv6, fragSplit, false, p.FragID[0]), echo[fragSplit:]...)
		return [][]byte{ipv6(src, dst, nhFragment, f1), ipv6(src, dst, nhFragment, f2)}, nil
	case ArmProbe:
		var out [][]byte
		for i, part := range [][]byte{echo[:fragSplit], echo[fragSplit:]} {
			pl := destOpts(nhFragment)
			pl = append(pl, fragHdr(nhICMPv6, i*fragSplit, i == 0, p.FragID[1])...)
			pl = append(pl, part...)
			out = append(out, ipv6(src, dst, nhDestOpts, pl))
		}
		return out, nil
	}
	return nil, errors.New("nfreasm6: unknown arm")
}

// echo is the ICMPv6 Echo Request arm a carries (nil if it cannot be built).
func (p *Plan) echo(a Arm) []byte {
	src, dst := p.Src.To16(), p.Dst.To16()
	if src == nil || dst == nil {
		return nil
	}
	if a == ArmProbe {
		return buildEcho(src, dst, probeIdent, probeSeq, p.markerFor(a), probeChecksum)
	}
	return buildEcho(src, dst, p.Ident, uint16(a)+1, p.markerFor(a), -1)
}

func ipv6(src, dst net.IP, nh byte, payload []byte) []byte {
	b := make([]byte, ipv6HeaderLen+len(payload))
	b[0] = 0x60
	binary.BigEndian.PutUint16(b[4:], uint16(len(payload)))
	b[6] = nh
	b[7] = HopLimit
	copy(b[8:24], src)
	copy(b[24:40], dst)
	copy(b[40:], payload)
	return b
}

// destOpts is an 8-byte Destination Options header holding one PadN option
// with 4 zero bytes (pure padding: every receiver accepts it).
func destOpts(next byte) []byte {
	return []byte{next, 0, 1, 4, 0, 0, 0, 0}
}

func fragHdr(next byte, offset int, more bool, id uint32) []byte {
	b := make([]byte, fragHdrLen)
	b[0] = next
	fo := uint16(offset/8) << 3
	if more {
		fo |= 1
	}
	binary.BigEndian.PutUint16(b[2:], fo)
	binary.BigEndian.PutUint32(b[4:], id)
	return b
}

// buildEcho builds a 64-byte ICMPv6 Echo Request. wantSum < 0 means a normal
// checksum; otherwise a 16-bit word in the data is chosen so that the correct
// checksum equals wantSum (nil if that is impossible).
func buildEcho(src, dst net.IP, ident, seq uint16, marker [markerLen]byte, wantSum int) []byte {
	m := make([]byte, echoLen)
	m[0] = icmpEchoRequest
	binary.BigEndian.PutUint16(m[4:], ident)
	binary.BigEndian.PutUint16(m[6:], seq)
	copy(m[8:], marker[:])
	if wantSum >= 0 {
		// checksum = ^fold(S); we need fold(S0 + w) == ^wantSum.
		s0 := onesSum(pseudo(src, dst, len(m)), m)
		w := onesAdd(uint16(^uint16(wantSum)), ^s0)
		binary.BigEndian.PutUint16(m[compensateAt:], w)
		if c := checksum(src, dst, m); c != uint16(wantSum) {
			return nil
		}
		binary.BigEndian.PutUint16(m[2:], uint16(wantSum))
		return m
	}
	binary.BigEndian.PutUint16(m[2:], checksum(src, dst, m))
	return m
}

func pseudo(src, dst net.IP, n int) []byte {
	b := make([]byte, 40)
	copy(b[0:16], src.To16())
	copy(b[16:32], dst.To16())
	binary.BigEndian.PutUint32(b[32:], uint32(n))
	b[39] = nhICMPv6
	return b
}

func onesAdd(a, b uint16) uint16 {
	s := uint32(a) + uint32(b)
	return uint16(s&0xffff + s>>16)
}

func onesSum(parts ...[]byte) uint16 {
	var s uint32
	for _, p := range parts {
		for i := 0; i+1 < len(p); i += 2 {
			s += uint32(binary.BigEndian.Uint16(p[i:]))
		}
		if len(p)%2 == 1 {
			s += uint32(p[len(p)-1]) << 8
		}
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return uint16(s)
}

// checksum computes the ICMPv6 checksum of m (whose checksum field is
// treated as zero).
func checksum(src, dst net.IP, m []byte) uint16 {
	c := make([]byte, len(m))
	copy(c, m)
	c[2], c[3] = 0, 0
	return ^onesSum(pseudo(src, dst, len(c)), c)
}

// ICMPChecksumOK verifies the checksum of an ICMPv6 message from src to dst.
func ICMPChecksumOK(src, dst net.IP, m []byte) bool {
	if len(m) < 4 {
		return false
	}
	return onesSum(pseudo(src, dst, len(m)), m) == 0xffff
}
