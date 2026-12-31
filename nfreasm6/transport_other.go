//go:build !linux && !windows

// Copyright 2026 Safebyte Consulting S.R.L.
// SPDX-License-Identifier: Apache-2.0

package nfreasm6

import (
	"errors"
	"net"
)

// Supported reports whether this platform has a raw transport.
const Supported = false

var errUnsupported = errors.New("nfreasm6: no raw IPv6 transport on this platform (Linux and Windows only)")

// Open is unavailable on this platform.
func Open(net.IP, uint32) (Transport, net.IP, func(), error) { return nil, nil, nil, errUnsupported }

// Egress is unavailable on this platform.
func Egress(net.IP, uint32) (string, error) { return "", errUnsupported }
