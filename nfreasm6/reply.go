// Copyright 2026 Safebyte Consulting S.R.L.
// SPDX-License-Identifier: Apache-2.0

package nfreasm6

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
)

// Reply is one ICMPv6 message the target (or a router) sent back, attributed
// to an arm of this run.
type Reply struct {
	Arm      Arm
	From     net.IP
	HopLimit int
	Type     byte
	Code     byte
	Pointer  uint32 // Parameter Problem pointer (type 4 only)
	// Quote describes the invoking packet an ICMPv6 error carried.
	QuoteNext     byte // the quoted IPv6 header's next header
	QuoteOptsNext byte // next header of a quoted Destination Options header (0 if none)
	QuoteHasFrag  bool // the quoted header chain still contains a Fragment header
	// BadEcho is set on an Echo Reply that carries this run's marker but is
	// not the exact answer to what the arm sent (nonzero code, another
	// identifier or sequence, a changed payload): never an echo, always an
	// unexpected answer (inconclusive).
	BadEcho string
}

func (r Reply) String() string {
	switch r.Type {
	case icmpEchoReply:
		if r.BadEcho != "" {
			return fmt.Sprintf("malformed echo-reply from %s hlim %d (%s)", r.From, r.HopLimit, r.BadEcho)
		}
		return fmt.Sprintf("echo-reply from %s hlim %d", r.From, r.HopLimit)
	case icmpParamProb:
		return fmt.Sprintf("param-problem code %d pointer %d from %s hlim %d (quote nh %d, destopts nh %d, frag %v)",
			r.Code, r.Pointer, r.From, r.HopLimit, r.QuoteNext, r.QuoteOptsNext, r.QuoteHasFrag)
	}
	return fmt.Sprintf("icmpv6 type %d code %d from %s hlim %d", r.Type, r.Code, r.From, r.HopLimit)
}

// IsEcho reports the exact Echo Reply to an arm (code 0, the arm's
// identifier, sequence and payload).
func (r Reply) IsEcho() bool { return r.Type == icmpEchoReply && r.BadEcho == "" }

// Parse attributes one received IPv6 packet to an arm of plan. It returns
// false for anything that is not a well-formed ICMPv6 message addressed to
// plan.Src that carries one of this run's markers (strict: a truncated or
// foreign packet is never evidence).
func (p *Plan) Parse(pkt []byte) (Reply, bool) {
	var r Reply
	if len(pkt) < ipv6HeaderLen+8 || pkt[0]>>4 != 6 {
		return r, false
	}
	plen := int(binary.BigEndian.Uint16(pkt[4:]))
	if ipv6HeaderLen+plen > len(pkt) || plen < 8 {
		return r, false
	}
	pkt = pkt[:ipv6HeaderLen+plen]
	if pkt[6] != nhICMPv6 {
		return r, false // replies carry no extension headers
	}
	src, dst := net.IP(pkt[8:24]), net.IP(pkt[24:40])
	if !dst.Equal(p.Src) {
		return r, false
	}
	m := pkt[ipv6HeaderLen:]
	if !ICMPChecksumOK(src, dst, m) {
		return r, false
	}
	r.From = append(net.IP(nil), src...)
	r.HopLimit = int(pkt[7])
	r.Type, r.Code = m[0], m[1]
	switch r.Type {
	case icmpEchoReply:
		if !src.Equal(p.Dst) {
			return r, false
		}
		a, ok := p.findMarker(m[8:])
		if !ok {
			return r, false
		}
		r.Arm = a
		want := p.echo(a)
		switch {
		case want == nil:
			r.BadEcho = "no echo built for the arm"
		case r.Code != 0:
			r.BadEcho = fmt.Sprintf("code %d", r.Code)
		case len(m) != len(want):
			r.BadEcho = fmt.Sprintf("%d bytes, sent %d", len(m), len(want))
		case !bytes.Equal(m[4:8], want[4:8]):
			r.BadEcho = fmt.Sprintf("identifier/sequence %x, sent %x", m[4:8], want[4:8])
		case !bytes.Equal(m[8:], want[8:]):
			r.BadEcho = "payload differs from the request"
		}
		return r, true
	case icmpParamProb, icmpDestUnreach, icmpTooBig, icmpTimeExceed:
		r.Pointer = binary.BigEndian.Uint32(m[4:])
		q := m[8:]
		if len(q) < ipv6HeaderLen || q[0]>>4 != 6 || !net.IP(q[8:24]).Equal(p.Src) || !net.IP(q[24:40]).Equal(p.Dst) {
			return r, false
		}
		a, ok := p.findMarker(q[ipv6HeaderLen:])
		if !ok {
			return r, false
		}
		r.Arm = a
		r.QuoteNext = q[6]
		nh, off := q[6], ipv6HeaderLen
		for i := 0; i < 4 && off+8 <= len(q); i++ {
			switch nh {
			case nhDestOpts:
				if r.QuoteOptsNext == 0 {
					r.QuoteOptsNext = q[off]
				}
				nh, off = q[off], off+(int(q[off+1])+1)*8
				continue
			case nhFragment:
				r.QuoteHasFrag = true
				nh, off = q[off], off+fragHdrLen
				continue
			}
			break
		}
		return r, true
	}
	return r, false
}

func (p *Plan) armOf(b []byte) (Arm, bool) {
	for a := Arm(0); a < numArms; a++ {
		m := p.markerFor(a)
		if bytes.Equal(b, m[:]) {
			return a, true
		}
	}
	return 0, false
}

func (p *Plan) findMarker(b []byte) (Arm, bool) {
	for a := Arm(0); a < numArms; a++ {
		m := p.markerFor(a)
		if bytes.Contains(b, m[:]) {
			return a, true
		}
	}
	return 0, false
}
