// Copyright 2026 Safebyte Consulting S.R.L.
// SPDX-License-Identifier: Apache-2.0

package nfreasm6

import (
	"errors"
	"fmt"
	"time"
)

// MaxPacketLen is the largest packet a run sends (IPv6 header included).
const MaxPacketLen = 112

// ErrBudget is returned when a send would exceed the per-run packet budget.
var ErrBudget = errors.New("nfreasm6: per-run packet budget exceeded")

// Limit wraps a transport so that it refuses, independently of Run, more
// than MaxPackets packets or any packet longer than MaxPacketLen. It is a
// second safety belt: Run already stays within both limits.
func Limit(t Transport) Transport { return &limited{inner: t} }

type limited struct {
	inner Transport
	sent  int
}

func (l *limited) SendPacket(pkt []byte) error {
	if len(pkt) > MaxPacketLen {
		return fmt.Errorf("%w: %d-byte packet (max %d)", ErrBudget, len(pkt), MaxPacketLen)
	}
	if l.sent >= MaxPackets {
		return fmt.Errorf("%w: %d packets already sent (max %d)", ErrBudget, l.sent, MaxPackets)
	}
	l.sent++
	return l.inner.SendPacket(pkt)
}

func (l *limited) Recv(deadline time.Time) (Packet, error) { return l.inner.Recv(deadline) }
func (l *limited) SeesOutgoing() bool                      { return l.inner.SeesOutgoing() }
