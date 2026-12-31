//go:build linux

// Copyright 2026 Safebyte Consulting S.R.L.
// SPDX-License-Identifier: Apache-2.0

package nfreasm6

import (
	"fmt"
	"net"
)

// sourceFor returns the local address the kernel uses towards dst (zone: the
// interface index of a link-local destination, else 0). It connects a UDP
// socket, which only selects a route: nothing is sent.
func sourceFor(dst net.IP, zone uint32) (net.IP, error) {
	host := dst.String()
	if zone != 0 {
		ifc, err := net.InterfaceByIndex(int(zone))
		if err != nil {
			return nil, err
		}
		host += "%" + ifc.Name
	}
	c, err := net.Dial("udp6", net.JoinHostPort(host, "9"))
	if err != nil {
		return nil, fmt.Errorf("no IPv6 route to %s: %w", dst, err)
	}
	defer c.Close()
	ua, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok || ua.IP.To4() != nil || ua.IP.To16() == nil {
		return nil, fmt.Errorf("no IPv6 source address towards %s", dst)
	}
	return ua.IP, nil
}

func linuxEgress(dst net.IP, zone uint32) (src net.IP, ifx int, err error) {
	if err := checkZone(dst, zone); err != nil {
		return nil, 0, err
	}
	if src, err = sourceFor(dst, zone); err != nil {
		return nil, 0, err
	}
	if ifx, err = InterfaceOf(src); err != nil {
		return nil, 0, err
	}
	if zone != 0 && uint32(ifx) != zone {
		return nil, 0, fmt.Errorf("%w: zone %d but source %s is on interface %d", ErrEgressDisagree, zone, src, ifx)
	}
	return src, ifx, nil
}

// Open opens the raw transport towards dst and returns it with the source
// address the route uses and a close function. Needs CAP_NET_RAW.
func Open(dst net.IP, zone uint32) (Transport, net.IP, func(), error) {
	src, ifx, err := linuxEgress(dst, zone)
	if err != nil {
		return nil, nil, nil, err
	}
	t, err := OpenRaw(dst, ifx)
	if err != nil {
		return nil, nil, nil, err
	}
	return t, src, t.Close, nil
}

// Egress describes the egress a run would use, without sending anything.
func Egress(dst net.IP, zone uint32) (string, error) {
	src, ifx, err := linuxEgress(dst, zone)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("ifIndex %d src %s (raw IPv6 socket, kernel neighbour discovery)", ifx, src), nil
}
