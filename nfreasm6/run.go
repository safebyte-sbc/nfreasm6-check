// Copyright 2026 Safebyte Consulting S.R.L.
// SPDX-License-Identifier: Apache-2.0

package nfreasm6

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"time"
)

// Packet is one IPv6 packet the transport saw: received from the network, or
// (Outgoing) a copy of what actually left this host after the local stack.
type Packet struct {
	At       time.Time
	Outgoing bool
	Data     []byte // starts at the IPv6 header
}

// Transport sends complete IPv6 packets and returns the IPv6 packets seen on
// the egress interface. Implementations must not alter a sent packet.
type Transport interface {
	// SendPacket puts one complete IPv6 packet (header included) on the wire.
	SendPacket(pkt []byte) error
	// Recv returns the next packet, or ErrTimeout at the deadline.
	Recv(deadline time.Time) (Packet, error)
	// SeesOutgoing reports whether Recv also returns this host's own
	// outgoing packets (then the run verifies the probe left unmodified).
	SeesOutgoing() bool
}

// ErrTimeout is returned by Transport.Recv at the deadline.
var ErrTimeout = errors.New("nfreasm6: receive timeout")

// Options bound one run. The zero value is replaced by the defaults.
type Options struct {
	ArmTimeout time.Duration // wait for each arm's answer (default 2 s)
	Gap        time.Duration // pause between packets of the run (default 250 ms)
}

func (o Options) withDefaults() Options {
	if o.ArmTimeout <= 0 {
		o.ArmTimeout = 2 * time.Second
	}
	if o.Gap <= 0 {
		o.Gap = 250 * time.Millisecond
	}
	return o
}

// probeResendXOR gives the probe resend a new fragment identification.
const probeResendXOR = 0x5a5a5a5a

// MaxPackets is the most packets one run sends: 1 + 1 + 2 + 2 + 2 (one probe
// resend when the first probe got no answer at all).
const MaxPackets = 8

// Observation is everything one run saw.
type Observation struct {
	Sent     [numArms]int  // packets sent per arm
	Answered [numArms]bool // the arm was given its full wait or an answer
	Replies  []Reply
	// WireMismatch names an arm whose packets did not leave this host
	// byte-identical (only when the transport sees outgoing packets).
	WireMismatch []Arm
	WireChecked  bool
	// LocalRefragment: this host's own conntrack refragmented our fragments
	// (identical bytes and layout except the Fragment identification).
	LocalRefragment bool
	Records         []Packet // sent + received packets of this run, for evidence/pcap
	Err             error    // a local send/receive failure (the run is unmeasured)
}

// RepliesFor returns the replies attributed to arm a.
func (o *Observation) RepliesFor(a Arm) []Reply {
	var out []Reply
	for _, r := range o.Replies {
		if r.Arm == a {
			out = append(out, r)
		}
	}
	return out
}

// NewPlan returns a plan with a fresh random marker, identifier and fragment
// identifications.
func NewPlan(src, dst net.IP) *Plan {
	p := &Plan{Src: src, Dst: dst}
	var b [8 + 2]byte
	_, _ = rand.Read(p.Marker[:])
	_, _ = rand.Read(b[:])
	p.Ident = binary.BigEndian.Uint16(b[8:])
	p.FragID[0] = binary.BigEndian.Uint32(b[0:]) | 1
	p.FragID[1] = binary.BigEndian.Uint32(b[4:]) | 1
	if p.FragID[1] == p.FragID[0] {
		p.FragID[1] ^= 0x80000000
	}
	return p
}

// Run sends the arms in order (plain, destopts, fragmented, probe) and stops
// at the first control that gets no echo: an unanswered control makes the
// probe meaningless, so it is never sent. The probe is resent once (new
// fragment identification) only if it got no answer at all.
func Run(ctx context.Context, t Transport, p *Plan, opt Options) *Observation {
	opt = opt.withDefaults()
	o := &Observation{WireChecked: t.SeesOutgoing()}
	var sent [][]byte
	sentArm := map[string]Arm{}
	send := func(a Arm) bool {
		pkts, err := p.Packets(a)
		if err != nil {
			o.Err = err
			return false
		}
		for i, pkt := range pkts {
			if i > 0 {
				sleep(ctx, 0) // fragments back to back
			}
			if err := t.SendPacket(pkt); err != nil {
				o.Err = err
				return false
			}
			o.Sent[a]++
			o.Records = append(o.Records, Packet{At: time.Now(), Outgoing: true, Data: pkt})
			sent = append(sent, pkt)
			sentArm[string(pkt)] = a
		}
		return true
	}
	seenOut := map[string]bool{}
	// wait collects packets until arm a has a reply or the deadline passes.
	wait := func(a Arm) {
		dl := time.Now().Add(opt.ArmTimeout)
		for ctx.Err() == nil {
			pk, err := t.Recv(dl)
			if errors.Is(err, ErrTimeout) {
				break
			}
			if err != nil {
				o.Err = err
				return
			}
			if pk.Outgoing {
				if _, ok := sentArm[string(pk.Data)]; ok {
					seenOut[string(pk.Data)] = true
				} else if orig := refragmentOf(sent, pk.Data); orig != nil {
					// conntrack on THIS host reassembled and refragmented the
					// packet: same bytes and layout, a new identification.
					seenOut[string(orig)] = true
					o.LocalRefragment = true
					o.Records = append(o.Records, pk)
				} else if isOurs(p, pk.Data) {
					// our addresses + a fragment/destopts chain we did not send
					// byte for byte: the local stack rewrote it.
					o.Records = append(o.Records, pk)
					o.WireMismatch = appendArm(o.WireMismatch, a)
				}
				continue
			}
			r, ok := p.Parse(pk.Data)
			if !ok {
				continue
			}
			o.Records = append(o.Records, pk)
			o.Replies = append(o.Replies, r)
			if r.Arm == a {
				if a != ArmProbe {
					break
				}
				// The probe keeps listening a short grace after its first
				// answer: a second, conflicting answer makes it inconclusive.
				if g := time.Now().Add(opt.Gap); g.Before(dl) {
					dl = g
				}
			}
		}
		o.Answered[a] = true
	}
	for a := ArmPlain; a < numArms; a++ {
		if ctx.Err() != nil {
			o.Err = ctx.Err()
			return o
		}
		if a > ArmPlain {
			sleep(ctx, opt.Gap)
		}
		if !send(a) {
			return o
		}
		wait(a)
		if o.Err != nil {
			return o
		}
		if a == ArmProbe && len(o.RepliesFor(ArmProbe)) == 0 {
			p.FragID[1] ^= probeResendXOR
			sleep(ctx, opt.Gap)
			if !send(a) {
				return o
			}
			wait(a)
		}
		if a != ArmProbe && !hasEcho(o.RepliesFor(a)) {
			break
		}
	}
	if o.WireChecked {
		for _, pkt := range sent {
			if !seenOut[string(pkt)] {
				o.WireMismatch = appendArm(o.WireMismatch, sentArm[string(pkt)])
			}
		}
	}
	return o
}

// refragmentOf returns the sent packet b equals except for the 32-bit
// identification of its Fragment header (the only field a local
// reassemble-and-refragment changed in the lab), or nil.
func refragmentOf(sent [][]byte, b []byte) []byte {
	for _, s := range sent {
		off := fragIDOffset(s)
		if off < 0 || len(s) != len(b) {
			continue
		}
		if bytes.Equal(s[:off], b[:off]) && bytes.Equal(s[off+4:], b[off+4:]) {
			return s
		}
	}
	return nil
}

// fragIDOffset is the offset of the Fragment identification in one of OUR
// packets (Fragment header directly after the IPv6 header, or after one
// Destination Options header), or -1.
func fragIDOffset(s []byte) int {
	switch {
	case len(s) >= ipv6HeaderLen+fragHdrLen && s[6] == nhFragment:
		return ipv6HeaderLen + 4
	case len(s) >= ipv6HeaderLen+destOptsLen+fragHdrLen && s[6] == nhDestOpts && s[ipv6HeaderLen] == nhFragment:
		return ipv6HeaderLen + destOptsLen + 4
	}
	return -1
}

// isOurs reports an outgoing packet that can only be a (rewritten) copy of
// one of ours: our addresses AND a Fragment / Destination Options first
// header, or an ICMPv6 Echo Request carrying this run's marker. The kernel's
// own neighbour discovery (NS/NA) or MLD to the target is not ours.
func isOurs(p *Plan, b []byte) bool {
	if len(b) < ipv6HeaderLen+8 || b[0]>>4 != 6 ||
		!bytes.Equal(b[8:24], p.Src.To16()) || !bytes.Equal(b[24:40], p.Dst.To16()) {
		return false
	}
	switch b[6] {
	case nhFragment, nhDestOpts:
		return true
	case nhICMPv6:
		if b[ipv6HeaderLen] != icmpEchoRequest {
			return false
		}
		_, ok := p.findMarker(b[ipv6HeaderLen:])
		return ok
	}
	return false
}

func appendArm(s []Arm, a Arm) []Arm {
	for _, x := range s {
		if x == a {
			return s
		}
	}
	return append(s, a)
}

func hasEcho(rs []Reply) bool {
	for _, r := range rs {
		if r.IsEcho() {
			return true
		}
	}
	return false
}

func sleep(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}
