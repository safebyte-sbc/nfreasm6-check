// Copyright 2026 Safebyte Consulting S.R.L.
// SPDX-License-Identifier: Apache-2.0

package nfreasm6

import (
	"fmt"
	"strings"
)

// Kind is the outcome of one run.
type Kind int

const (
	// Inconclusive: nothing can be claimed (no path, filtered, silence,
	// unexpected answer, not Linux, local failure). Never "clean".
	Inconclusive Kind = iota
	// Vulnerable: every control answered and the probe got the vulnerable
	// kernel's own Parameter Problem (code 1, pointer 48, reassembled quote).
	Vulnerable
	// NotObserved: the probe was answered with an Echo Reply. A fixed kernel
	// and a kernel WITHOUT conntrack IPv6 defrag both do this, so it is not
	// "patched" either: the flaw was not observable.
	NotObserved
)

func (k Kind) String() string {
	switch k {
	case Vulnerable:
		return "VULNERABLE-BEHAVIOUR"
	case NotObserved:
		return "NOT-OBSERVED"
	}
	return "INCONCLUSIVE"
}

// Verdict is the decision over one Observation.
type Verdict struct {
	Kind   Kind
	Reason string
	// Linux is true when every reply of the target carried a hop limit whose
	// initial value is 64 (Linux default) — required for Vulnerable.
	Linux bool
	// InitialHopLimit inferred from the plain control's echo (0 if none).
	InitialHopLimit int
	// Steps is one line per arm for the evidence.
	Steps []string
}

// initialHopLimit maps an observed hop limit to the smallest common initial
// value (64 Linux/BSD/macOS, 128 Windows, 255 network stacks).
func initialHopLimit(h int) int {
	switch {
	case h <= 0:
		return 0
	case h <= 64:
		return 64
	case h <= 128:
		return 128
	}
	return 255
}

// Decide is the pure decision over a run (fails closed: every unexpected
// shape is Inconclusive).
func Decide(o *Observation) Verdict {
	var v Verdict
	for a := ArmPlain; a < numArms; a++ {
		if o.Sent[a] == 0 {
			continue
		}
		var parts []string
		for _, r := range o.RepliesFor(a) {
			parts = append(parts, r.String())
		}
		if len(parts) == 0 {
			parts = append(parts, "no answer")
		}
		v.Steps = append(v.Steps, fmt.Sprintf("%s (%d pkt): %s", a, o.Sent[a], strings.Join(parts, "; ")))
	}
	if o.LocalRefragment {
		v.Steps = append(v.Steps, "note: this host's own conntrack refragmented the fragments; every one left with the built bytes and layout, only the Fragment identification changed")
	}
	fail := func(why string) Verdict { v.Kind, v.Reason = Inconclusive, why; return v }
	if o.Err != nil {
		return fail("local send/receive failure: " + o.Err.Error())
	}
	if len(o.WireMismatch) > 0 {
		var n []string
		for _, a := range o.WireMismatch {
			n = append(n, a.String())
		}
		return fail("the local stack did not send the packets as built (" + strings.Join(n, ", ") + "): conntrack defrag on THIS host rewrites outgoing fragments")
	}

	// Controls: each must be answered by the target's own Echo Reply only.
	targetOnly := func(a Arm) (echo *Reply, other []Reply) {
		for _, r := range o.RepliesFor(a) {
			r := r
			if r.IsEcho() && echo == nil {
				echo = &r
				continue
			}
			other = append(other, r)
		}
		return echo, other
	}
	controls := []struct {
		a   Arm
		why string
	}{
		{ArmPlain, "no ICMPv6 Echo Reply to a plain echo: no IPv6 path to the target or ICMPv6 filtered"},
		{ArmDestOpts, "no Echo Reply to an unfragmented echo with a Destination Options header: extension headers are filtered on the path or by the host"},
		{ArmFrag, "no Echo Reply to a fragmented echo: IPv6 fragments are filtered on the path or by the host"},
	}
	linux := true
	for _, c := range controls {
		if o.Sent[c.a] == 0 {
			return fail(c.why + " (not sent: an earlier control failed)")
		}
		e, other := targetOnly(c.a)
		if e == nil {
			if len(other) > 0 {
				return fail(c.why + " (" + other[0].String() + ")")
			}
			return fail(c.why)
		}
		if len(other) > 0 {
			return fail(fmt.Sprintf("%s answered with an echo AND %s", c.a, other[0]))
		}
		ih := initialHopLimit(e.HopLimit)
		if c.a == ArmPlain {
			v.InitialHopLimit = ih
		}
		if ih != 64 {
			linux = false
		}
	}
	v.Linux = linux

	pr := o.RepliesFor(ArmProbe)
	if o.Sent[ArmProbe] == 0 {
		return fail("probe not sent")
	}
	var echo, vuln bool
	var other []Reply
	for _, r := range pr {
		switch {
		case r.IsEcho():
			echo = true
		case isVulnerableAnswer(r, o):
			vuln = true
			if initialHopLimit(r.HopLimit) != 64 {
				linux = false
				v.Linux = false
			}
		default:
			other = append(other, r)
		}
	}
	switch {
	case echo && !vuln && len(other) == 0:
		v.Kind = NotObserved
		v.Reason = "the probe (Destination Options before the Fragment header) was answered with an Echo Reply: the kernel is fixed OR conntrack IPv6 defrag is not active on it — not distinguishable remotely, not clean"
		return v
	case vuln && !echo && len(other) == 0:
		if !linux {
			return fail(fmt.Sprintf("the probe got the vulnerable-kernel Parameter Problem (code 1, pointer %d) but the reply hop limits do not match a Linux host (initial %d): indicator only", VulnerablePointer, v.InitialHopLimit))
		}
		v.Kind = Vulnerable
		v.Reason = fmt.Sprintf("all three controls were answered with Echo Replies, and the reassembled probe was answered with ICMPv6 Parameter Problem code 1 (unrecognized Next Header) pointer %d — the ICMPv6 type byte parsed as a Destination Options header: the pre-fix nf_ct_frag6_reasm() transport-header handling, with conntrack IPv6 defrag active", VulnerablePointer)
		return v
	case len(pr) == 0:
		return fail("the probe got no answer while every control was answered: the combination of an extension header before a Fragment header is dropped on the path or by the host (a vulnerable kernel answers it with a Parameter Problem; silence proves nothing)")
	case echo && vuln:
		return fail("the probe got both an Echo Reply and the vulnerable Parameter Problem")
	}
	return fail("the probe got an unexpected answer: " + other[0].String())
}

// isVulnerableAnswer is the vulnerable kernel's own answer: Parameter Problem
// code 1 from the target, pointer 48, quoting the REASSEMBLED probe (no
// Fragment header left, Destination Options next header rewritten to ICMPv6).
func isVulnerableAnswer(r Reply, o *Observation) bool {
	if r.Type != icmpParamProb || r.Code != 1 || r.Pointer != VulnerablePointer {
		return false
	}
	if r.QuoteNext != nhDestOpts || r.QuoteOptsNext != nhICMPv6 || r.QuoteHasFrag {
		return false
	}
	// From the target itself (the plain control's echo source).
	for _, c := range o.RepliesFor(ArmPlain) {
		if c.IsEcho() && c.From.Equal(r.From) {
			return true
		}
	}
	return false
}
