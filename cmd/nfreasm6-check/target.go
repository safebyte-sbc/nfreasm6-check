// Copyright 2026 Safebyte Consulting S.R.L.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// target is the one host a run may probe.
type target struct {
	ip   net.IP
	zone uint32 // interface index of a link-local destination, else 0
	text string // as given (with the zone)
}

// parseTarget accepts exactly ONE IPv6 unicast address literal, optionally
// with a zone (fe80::1%eth0, fe80::1%6). Ranges, prefixes, lists, host names,
// IPv4 and IPv4-mapped addresses, multicast, loopback and the unspecified
// address are refused: the tool probes one host per run.
func parseTarget(s string, zoneIndex func(name string) (int, error)) (target, error) {
	var t target
	s = strings.TrimSpace(s)
	if s == "" {
		return t, errors.New("-dst is required")
	}
	s = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
	addrPart, _, _ := strings.Cut(s, "%")
	if strings.ContainsAny(addrPart, "/,;- \t*") || strings.ContainsAny(s, ", \t") {
		return t, fmt.Errorf("%q: one IPv6 address only (no prefixes, ranges or lists)", s)
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return t, fmt.Errorf("%q is not an IPv6 address literal", s)
	}
	if !a.Is6() || a.Is4In6() {
		return t, fmt.Errorf("%s: not an IPv6 address (IPv4 and IPv4-mapped are not supported)", s)
	}
	if a.IsMulticast() || a.IsUnspecified() || a.IsLoopback() {
		return t, fmt.Errorf("%s: must be the unicast address of one other host", s)
	}
	if z := a.Zone(); z != "" {
		if !a.IsLinkLocalUnicast() {
			return t, fmt.Errorf("%s: a zone is only valid on a link-local address", s)
		}
		n, err := strconv.Atoi(z)
		if err != nil {
			if n, err = zoneIndex(z); err != nil {
				return t, fmt.Errorf("unknown zone %q: %v", z, err)
			}
		}
		if n <= 0 {
			return t, fmt.Errorf("invalid zone %q", z)
		}
		t.zone = uint32(n)
	} else if a.IsLinkLocalUnicast() {
		return t, fmt.Errorf("%s: a link-local address needs a zone, e.g. %s%%eth0", s, s)
	}
	t.ip = net.IP(a.WithZone("").AsSlice())
	t.text = a.String()
	return t, nil
}

func ifIndexByName(name string) (int, error) {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return 0, err
	}
	return ifc.Index, nil
}

// isLocal reports an address held by this host (probing yourself is not a
// measurement of another kernel).
func isLocal(ip net.IP) bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.Equal(ip) {
			return true
		}
	}
	return false
}
