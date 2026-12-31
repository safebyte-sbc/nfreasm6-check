// Copyright 2026 Safebyte Consulting S.R.L.
// SPDX-License-Identifier: Apache-2.0

package nfreasm6

import (
	"context"
	"errors"
	"testing"
	"time"
)

type nullTransport struct{ n int }

func (t *nullTransport) SendPacket([]byte) error        { t.n++; return nil }
func (t *nullTransport) Recv(time.Time) (Packet, error) { return Packet{}, ErrTimeout }
func (t *nullTransport) SeesOutgoing() bool             { return false }

func TestLimitRefusesBeyondTheBudget(t *testing.T) {
	in := &nullTransport{}
	l := Limit(in)
	for i := 0; i < MaxPackets; i++ {
		if err := l.SendPacket(make([]byte, MaxPacketLen)); err != nil {
			t.Fatalf("packet %d: %v", i, err)
		}
	}
	if err := l.SendPacket(make([]byte, 48)); !errors.Is(err, ErrBudget) {
		t.Fatalf("packet %d accepted: %v", MaxPackets+1, err)
	}
	if err := Limit(in).SendPacket(make([]byte, MaxPacketLen+1)); !errors.Is(err, ErrBudget) {
		t.Fatalf("oversized packet accepted: %v", err)
	}
	if in.n != MaxPackets {
		t.Fatalf("inner transport got %d packets", in.n)
	}
}

// A full run against a silent host (every arm unanswered) stays within the
// budget: the plain control is unanswered, so nothing else is sent.
func TestRunAgainstSilentHostSendsOnePacket(t *testing.T) {
	in := &nullTransport{}
	o := Run(context.Background(), Limit(in), NewPlan(tSrc, tDst), fastOpt)
	if in.n != 1 || Decide(o).Kind != Inconclusive {
		t.Fatalf("sent %d, verdict %s", in.n, Decide(o).Kind)
	}
}

// The worst case (every control answered, the probe silent, one resend) is
// exactly MaxPackets packets and never trips the limit.
func TestWorstCaseRunFitsTheLimit(t *testing.T) {
	s := &simTarget{vulnerable: true, conntrack: true, dropCombo: true, hopLimit: 63}
	o := Run(context.Background(), Limit(s), NewPlan(tSrc, tDst), fastOpt)
	n := 0
	for _, k := range o.Sent {
		n += k
	}
	if o.Err != nil || n != MaxPackets {
		t.Fatalf("sent %d, err %v", n, o.Err)
	}
}
