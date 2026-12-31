// Copyright 2026 Safebyte Consulting S.R.L.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"testing"
)

func fakeZones(name string) (int, error) {
	if name == "eth0" {
		return 2, nil
	}
	return 0, errors.New("no such interface")
}

func TestParseTargetAcceptsOneAddress(t *testing.T) {
	for in, zone := range map[string]uint32{
		"2001:db8::5":     0,
		"[2001:db8::5]":   0,
		"fd00:1::2":       0,
		"fe80::1%eth0":    2,
		"fe80::1%6":       6,
		" 2001:db8::5 \n": 0,
	} {
		tg, err := parseTarget(in, fakeZones)
		if err != nil {
			t.Errorf("%q: %v", in, err)
			continue
		}
		if tg.zone != zone || tg.ip.To16() == nil || tg.ip.To4() != nil {
			t.Errorf("%q: %+v", in, tg)
		}
	}
}

func TestParseTargetRefusesEverythingButOneHost(t *testing.T) {
	for _, in := range []string{
		"",
		"2001:db8::/64",           // prefix
		"2001:db8::1-2001:db8::9", // range
		"2001:db8::1,2001:db8::2", // list
		"2001:db8::1 2001:db8::2",
		"2001:db8::*",
		"192.0.2.1",        // IPv4
		"::ffff:192.0.2.1", // IPv4-mapped
		"ff02::1",          // multicast: every host on the link
		"::1",              // loopback
		"::",               // unspecified
		"fe80::1",          // link-local without zone
		"fe80::1%nosuch",   // unknown zone
		"fe80::1%0",
		"2001:db8::1%eth0", // zone on a global address
		"example.com",
	} {
		if tg, err := parseTarget(in, fakeZones); err == nil {
			t.Errorf("%q accepted: %+v", in, tg)
		}
	}
}
