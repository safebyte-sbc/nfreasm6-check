// Copyright 2026 Safebyte Consulting S.R.L.
// SPDX-License-Identifier: Apache-2.0

package nfreasm6

import "bytes"

// Replay rebuilds the Observation of a recorded run (Plan + Records, as the
// probe tool dumps them) with Run's attribution rules, so a capture can be
// decided again offline: a sent packet is recognised by its exact bytes (the
// probe resend included), replies go through Parse, outgoing copies through
// the local-refragment / rewritten-probe checks. The "every sent packet was
// seen leaving" check needs the live transport and is not replayed.
func Replay(p *Plan, recs []Packet) *Observation {
	o := &Observation{}
	var sent [][]byte
	for _, r := range recs {
		if !r.Outgoing {
			if rep, ok := p.Parse(r.Data); ok {
				o.Replies = append(o.Replies, rep)
			}
			o.Records = append(o.Records, r)
			continue
		}
		if a, ok := sentArm(p, r.Data); ok {
			o.Sent[a]++
			sent = append(sent, r.Data)
		} else if refragmentOf(sent, r.Data) != nil {
			o.LocalRefragment = true
		} else if isOurs(p, r.Data) {
			o.WireMismatch = appendArm(o.WireMismatch, ArmProbe)
		}
		o.Records = append(o.Records, r)
	}
	return o
}

// sentArm recognises a packet plan p built, including the probe resend (Run
// flips the probe's fragment identification with probeResendXOR; a plan
// dumped after the resend flips back the same way).
func sentArm(p *Plan, b []byte) (Arm, bool) {
	resend := *p
	resend.FragID[1] ^= probeResendXOR
	for _, pl := range []*Plan{p, &resend} {
		for a := Arm(0); a < numArms; a++ {
			pk, err := pl.Packets(a)
			if err != nil {
				continue
			}
			for _, x := range pk {
				if bytes.Equal(x, b) {
					return a, true
				}
			}
		}
	}
	return 0, false
}
