// Copyright 2026 Safebyte Consulting S.R.L.
// SPDX-License-Identifier: Apache-2.0

package nfreasm6

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"
)

// simTarget emulates the target's IPv6 input path as the lab showed it
// (mainline 6.12.122/123, 6.18.68/69, Ubuntu 6.8.0-155).
type simTarget struct {
	vulnerable bool // kernel without the fix
	conntrack  bool // conntrack IPv6 defrag active
	hopLimit   byte // observed hop limit of the target's replies

	dropFrag, dropDestOpts, dropCombo, dropEcho, dropParamProb bool

	// Off-script answers to the reassembled probe (FP repros).
	probeAnswer func(src, dst net.IP, reasm []byte) []byte
	// A router answers the probe instead of the target.
	routerParamProb net.IP

	seesOut bool
	rewrite func([]byte) []byte // this host's stack rewriting an outgoing packet

	// mangleEcho alters an Echo Reply before its checksum (probe: the echo
	// to the probe only; otherwise every echo).
	mangleEcho      func(m []byte)
	mangleProbeOnly bool

	frags map[uint32][][]byte
	queue []Packet
}

func (s *simTarget) SeesOutgoing() bool { return s.seesOut }

func (s *simTarget) Recv(time.Time) (Packet, error) {
	if len(s.queue) == 0 {
		return Packet{}, ErrTimeout
	}
	p := s.queue[0]
	s.queue = s.queue[1:]
	return p, nil
}

func (s *simTarget) push(b []byte) {
	if b != nil {
		s.queue = append(s.queue, Packet{At: time.Now(), Data: b})
	}
}

func (s *simTarget) SendPacket(pkt []byte) error {
	wire := pkt
	if s.rewrite != nil {
		wire = s.rewrite(pkt)
	}
	if s.seesOut {
		s.queue = append(s.queue, Packet{At: time.Now(), Outgoing: true, Data: append([]byte(nil), wire...)})
	}
	src, dst := net.IP(wire[8:24]), net.IP(wire[24:40])
	nh, off := wire[6], ipv6HeaderLen
	hasOpts := false
	if nh == nhDestOpts {
		if s.dropDestOpts {
			return nil
		}
		hasOpts = true
		nh, off = wire[off], off+destOptsLen
	}
	if nh == nhFragment {
		if s.dropFrag || (hasOpts && s.dropCombo) {
			return nil
		}
		if s.frags == nil {
			s.frags = map[uint32][][]byte{}
		}
		id := binary.BigEndian.Uint32(wire[off+4:])
		s.frags[id] = append(s.frags[id], wire)
		if len(s.frags[id]) < 2 {
			return nil
		}
		fs := s.frags[id]
		delete(s.frags, id)
		first := fs[0]
		if binary.BigEndian.Uint16(fs[1][off+2:])&0xfff8 == 0 {
			first = fs[1]
		}
		var payload []byte
		for _, f := range fs { // offset 0 first
			if binary.BigEndian.Uint16(f[off+2:])&0xfff8 == 0 {
				payload = append(payload, f[off+fragHdrLen:]...)
			}
		}
		for _, f := range fs {
			if binary.BigEndian.Uint16(f[off+2:])&0xfff8 != 0 {
				payload = append(payload, f[off+fragHdrLen:]...)
			}
		}
		// reassembled: unfragmentable part with the Fragment header removed
		reasm := append([]byte(nil), first[:off]...)
		if hasOpts {
			reasm[ipv6HeaderLen] = first[off] // previous header's next header := fragment's
		} else {
			reasm[6] = first[off]
		}
		reasm = append(reasm, payload...)
		binary.BigEndian.PutUint16(reasm[4:], uint16(len(reasm)-ipv6HeaderLen))
		if hasOpts {
			if s.routerParamProb != nil {
				s.push(icmpErr(s.routerParamProb, src, 60, icmpParamProb, 1, VulnerablePointer, reasm))
				return nil
			}
			if s.probeAnswer != nil {
				s.push(s.probeAnswer(dst, src, reasm))
				return nil
			}
			if s.vulnerable && s.conntrack {
				if !s.dropParamProb {
					s.push(icmpErr(dst, src, s.hopLimit, icmpParamProb, 1, VulnerablePointer, reasm))
				}
				return nil
			}
		}
		s.push(s.echoReply(dst, src, payload))
		return nil
	}
	if nh == nhICMPv6 {
		s.push(s.echoReply(dst, src, wire[off:]))
	}
	return nil
}

func (s *simTarget) echoReply(from, to net.IP, req []byte) []byte {
	if s.dropEcho || len(req) < 8 || req[0] != icmpEchoRequest {
		return nil
	}
	m := append([]byte(nil), req...)
	m[0] = icmpEchoReply
	m[2], m[3] = 0, 0
	if s.mangleEcho != nil && (!s.mangleProbeOnly || binary.BigEndian.Uint16(m[4:]) == probeIdent) {
		s.mangleEcho(m)
	}
	binary.BigEndian.PutUint16(m[2:], checksum(from, to, m))
	b := ipv6(from, to, nhICMPv6, m)
	b[7] = s.hopLimit
	return b
}

func icmpErr(from, to net.IP, hl byte, typ, code byte, ptr uint32, quote []byte) []byte {
	m := make([]byte, 8, 8+len(quote))
	m[0], m[1] = typ, code
	binary.BigEndian.PutUint32(m[4:], ptr)
	m = append(m, quote...)
	binary.BigEndian.PutUint16(m[2:], checksum(from, to, m))
	b := ipv6(from, to, nhICMPv6, m)
	b[7] = hl
	return b
}

var fastOpt = Options{ArmTimeout: time.Millisecond, Gap: time.Nanosecond}

func runSim(t *testing.T, s *simTarget) (*Observation, Verdict) {
	t.Helper()
	if s.hopLimit == 0 {
		s.hopLimit = 63
	}
	o := Run(context.Background(), s, NewPlan(tSrc, tDst), fastOpt)
	return o, Decide(o)
}

func TestSimVerdicts(t *testing.T) {
	cases := []struct {
		name string
		sim  simTarget
		want Kind
		why  string // substring of the reason
	}{
		{"vulnerable+conntrack", simTarget{vulnerable: true, conntrack: true}, Vulnerable, "pointer 48"},
		{"fixed+conntrack", simTarget{conntrack: true}, NotObserved, "fixed OR conntrack"},
		{"vulnerable, no conntrack", simTarget{vulnerable: true}, NotObserved, "fixed OR conntrack"},
		{"fixed, no conntrack", simTarget{}, NotObserved, ""},
		// path / host filtering: never a finding, never clean
		{"fragments filtered", simTarget{vulnerable: true, conntrack: true, dropFrag: true}, Inconclusive, "fragments are filtered"},
		{"destopts filtered", simTarget{vulnerable: true, conntrack: true, dropDestOpts: true}, Inconclusive, "extension headers are filtered"},
		{"combination filtered", simTarget{vulnerable: true, conntrack: true, dropCombo: true}, Inconclusive, "silence proves nothing"},
		{"outgoing param-problem dropped", simTarget{vulnerable: true, conntrack: true, dropParamProb: true}, Inconclusive, "silence proves nothing"},
		{"no ICMPv6 echo", simTarget{vulnerable: true, conntrack: true, dropEcho: true}, Inconclusive, "no IPv6 path"},
		// FP repros
		{"Windows hop limit shows the pattern", simTarget{vulnerable: true, conntrack: true, hopLimit: 127}, Inconclusive, "indicator only"},
		{"router answers with the same param problem", simTarget{routerParamProb: net.ParseIP("fd00:1::fe")}, Inconclusive, "unexpected answer"},
		{"param problem at the DestOpts pointer (another stack rejecting the order)", simTarget{probeAnswer: func(f, to net.IP, r []byte) []byte {
			return icmpErr(f, to, 63, icmpParamProb, 1, 40, r)
		}}, Inconclusive, "unexpected answer"},
		{"param problem code 2 (unrecognized option)", simTarget{probeAnswer: func(f, to net.IP, r []byte) []byte {
			return icmpErr(f, to, 63, icmpParamProb, 2, VulnerablePointer, r)
		}}, Inconclusive, "unexpected answer"},
		{"param problem quoting the fragment (not reassembled)", simTarget{probeAnswer: func(f, to net.IP, r []byte) []byte {
			q := append([]byte(nil), r[:ipv6HeaderLen]...)
			q[6] = nhDestOpts
			q = append(q, destOpts(nhFragment)...)
			q = append(q, fragHdr(nhICMPv6, 0, true, 7)...)
			q = append(q, r[ipv6HeaderLen+destOptsLen:]...)
			return icmpErr(f, to, 63, icmpParamProb, 1, VulnerablePointer, q)
		}}, Inconclusive, "unexpected answer"},
		{"destination unreachable", simTarget{probeAnswer: func(f, to net.IP, r []byte) []byte {
			return icmpErr(f, to, 63, icmpDestUnreach, 1, 0, r)
		}}, Inconclusive, "unexpected answer"},
		{"bad checksum on the vulnerable answer is ignored", simTarget{probeAnswer: func(f, to net.IP, r []byte) []byte {
			b := icmpErr(f, to, 63, icmpParamProb, 1, VulnerablePointer, r)
			b[ipv6HeaderLen+2] ^= 0xff
			return b
		}}, Inconclusive, "silence proves nothing"},
		{"truncated vulnerable answer is ignored", simTarget{probeAnswer: func(f, to net.IP, r []byte) []byte {
			b := icmpErr(f, to, 63, icmpParamProb, 1, VulnerablePointer, r)
			return b[:ipv6HeaderLen+8+20]
		}}, Inconclusive, "silence proves nothing"},
		{"echo AND param problem", simTarget{probeAnswer: func(f, to net.IP, r []byte) []byte {
			return icmpErr(f, to, 63, icmpParamProb, 1, VulnerablePointer, r)
		}}, Inconclusive, ""},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			s := c.sim
			if c.name == "echo AND param problem" {
				pa := s.probeAnswer
				s.probeAnswer = func(f, to net.IP, r []byte) []byte {
					s.push(s.echoReply(f, to, r[ipv6HeaderLen+destOptsLen:]))
					return pa(f, to, r)
				}
			}
			o, v := runSim(t, &s)
			if v.Kind != c.want {
				t.Fatalf("verdict %s (%s), want %s; steps %v", v.Kind, v.Reason, c.want, v.Steps)
			}
			if c.why != "" && !strings.Contains(v.Reason, c.why) {
				t.Fatalf("reason %q lacks %q", v.Reason, c.why)
			}
			n := 0
			for _, k := range o.Sent {
				n += k
			}
			if n > MaxPackets {
				t.Fatalf("sent %d packets > %d", n, MaxPackets)
			}
		})
	}
}

// A failed control stops the run: the probe is never sent (fewer packets,
// and no claim can rest on it).
func TestSimProbeNotSentAfterFailedControl(t *testing.T) {
	o, v := runSim(t, &simTarget{vulnerable: true, conntrack: true, dropDestOpts: true})
	if o.Sent[ArmProbe] != 0 || o.Sent[ArmFrag] != 0 || v.Kind != Inconclusive {
		t.Fatalf("sent %v verdict %s", o.Sent, v.Kind)
	}
	o, _ = runSim(t, &simTarget{vulnerable: true, conntrack: true, dropCombo: true})
	if o.Sent[ArmProbe] != 4 {
		t.Fatalf("silent probe must be resent exactly once: sent %d", o.Sent[ArmProbe])
	}
}

// Fail-open repros: no data, a local error, a rewritten probe.
func TestDecideFailsClosed(t *testing.T) {
	if v := Decide(&Observation{}); v.Kind != Inconclusive {
		t.Fatalf("empty observation: %s", v.Kind)
	}
	o := &Observation{Err: ErrTimeout}
	o.Sent = [numArms]int{1, 1, 2, 2}
	if v := Decide(o); v.Kind != Inconclusive {
		t.Fatalf("local error: %s", v.Kind)
	}
	// this host's stack moved the Fragment header (not just the identification)
	_, v := runSim(t, &simTarget{vulnerable: true, conntrack: true, seesOut: true, rewrite: func(b []byte) []byte {
		if b[6] == nhDestOpts && b[ipv6HeaderLen] == nhFragment {
			c := append([]byte(nil), b...)
			c[6] = nhFragment
			copy(c[ipv6HeaderLen:], append(fragHdr(nhDestOpts, 0, false, 9)[:8], destOpts(nhICMPv6)...))
			return c
		}
		return b
	}})
	if v.Kind != Inconclusive || !strings.Contains(v.Reason, "did not send the packets as built") {
		t.Fatalf("rewritten probe: %s %s", v.Kind, v.Reason)
	}
	// the transport sees outgoing traffic but our packets never appear
	s := &simTarget{vulnerable: true, conntrack: true}
	o2 := Run(context.Background(), &hideOut{s}, NewPlan(tSrc, tDst), fastOpt)
	if v := Decide(o2); v.Kind != Inconclusive {
		t.Fatalf("unseen outgoing packets: %s", v.Kind)
	}
}

type hideOut struct{ *simTarget }

func (h *hideOut) SeesOutgoing() bool { return true }

// The scanner host's own conntrack refragments with a new identification
// (lab: Ubuntu 6.8 and 6.12.122 as scanners): accepted, noted, decided.
func TestSimLocalRefragmentAccepted(t *testing.T) {
	s := &simTarget{vulnerable: true, conntrack: true, seesOut: true, rewrite: func(b []byte) []byte {
		if off := fragIDOffset(b); off > 0 {
			c := append([]byte(nil), b...)
			c[off] ^= 0x55
			return c
		}
		return b
	}}
	o, v := runSim(t, s)
	if v.Kind != Vulnerable || !o.LocalRefragment {
		t.Fatalf("verdict %s refrag %v (%s)", v.Kind, o.LocalRefragment, v.Reason)
	}
	// the kernel's own NDP to the target is not a rewritten probe
	s = &simTarget{conntrack: true, seesOut: true}
	s.queue = append(s.queue, Packet{Outgoing: true, Data: ipv6(tSrc, tDst, nhICMPv6, []byte{136, 0, 0, 0, 0x60, 0, 0, 0})})
	if _, v := runSim(t, s); v.Kind != NotObserved {
		t.Fatalf("neighbour advertisement read as a rewrite: %s %s", v.Kind, v.Reason)
	}
}

// An Echo Reply counts only when it is the exact answer to the arm: code 0,
// the arm's identifier and sequence, the payload unchanged. Otherwise the
// controls fail (inconclusive), and on the probe the answer is unexpected:
// never NOT-OBSERVED, whose conclusive run would close an existing finding.
func TestEchoReplyMustMatchTheRequest(t *testing.T) {
	mangles := map[string]func(m []byte){
		"nonzero code":     func(m []byte) { m[1] = 1 },
		"wrong sequence":   func(m []byte) { m[7] ^= 0x01 },
		"wrong identifier": func(m []byte) { m[4] ^= 0x80 },
		"payload changed":  func(m []byte) { m[echoLen-1] ^= 0xff },
		"payload truncated (marker kept)": func(m []byte) {
			for i := 8 + markerLen + 4; i < echoLen; i++ {
				m[i] = 0x41
			}
		},
	}
	for name, fn := range mangles {
		for _, probeOnly := range []bool{false, true} {
			for _, vuln := range []bool{false, true} {
				s := &simTarget{vulnerable: vuln, conntrack: true, mangleEcho: fn, mangleProbeOnly: probeOnly}
				_, v := runSim(t, s)
				want := Inconclusive
				if probeOnly && vuln {
					want = Vulnerable // the probe got the Parameter Problem, not an echo
				}
				if v.Kind != want {
					t.Errorf("%s (probe only %v, vulnerable %v): %s (%s), want %s", name, probeOnly, vuln, v.Kind, v.Reason, want)
				}
				if v.Kind == NotObserved {
					t.Errorf("%s: a malformed echo read as NOT-OBSERVED (conclusive)", name)
				}
			}
		}
	}
}

func TestParseFlagsMalformedEcho(t *testing.T) {
	p := NewPlan(tSrc, tDst)
	pk, _ := p.Packets(ArmPlain)
	req := pk[0][ipv6HeaderLen:]
	reply := func(fn func([]byte)) []byte {
		m := append([]byte(nil), req...)
		m[0] = icmpEchoReply
		if fn != nil {
			fn(m)
		}
		m[2], m[3] = 0, 0
		binary.BigEndian.PutUint16(m[2:], checksum(tDst, tSrc, m))
		return ipv6(tDst, tSrc, nhICMPv6, m)
	}
	if r, ok := p.Parse(reply(nil)); !ok || !r.IsEcho() || r.Arm != ArmPlain {
		t.Fatalf("exact echo: %+v %v", r, ok)
	}
	for name, fn := range map[string]func([]byte){
		"code": func(m []byte) { m[1] = 3 },
		"seq":  func(m []byte) { binary.BigEndian.PutUint16(m[6:], 9) },
		"data": func(m []byte) { m[40] ^= 1 },
	} {
		r, ok := p.Parse(reply(fn))
		if !ok || r.IsEcho() || r.BadEcho == "" || r.Arm != ArmPlain {
			t.Errorf("%s: %+v %v (want a flagged malformed echo)", name, r, ok)
		}
	}
}
