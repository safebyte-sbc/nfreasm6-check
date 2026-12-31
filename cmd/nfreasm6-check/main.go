// Copyright 2026 Safebyte Consulting S.R.L.
// SPDX-License-Identifier: Apache-2.0

// Command nfreasm6-check runs a read-only remote check for CVE-2026-157642
// (Linux netfilter nf_conntrack_reasm IPv6 reassembly transport-header bug)
// against ONE IPv6 host: at most 8 ICMPv6 packets of at most 112 bytes, no
// TCP, no service contacted, no bypass attempted.
//
// Linux: raw IPv6 socket + AF_PACKET, needs CAP_NET_RAW (or root).
// Windows: Npcap at layer 2, needs Npcap installed and Administrator.
//
// Only test systems you are authorized to test.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/safebyte-sbc/nfreasm6-check/nfreasm6"
)

// version is set at build time (-ldflags "-X main.version=...").
var version = "0.1.0-dev"

// Exit codes.
const (
	exitNotObserved  = 0
	exitError        = 1 // not tested: local failure, bad usage of the host
	exitUsage        = 2
	exitVulnerable   = 3
	exitInconclusive = 4
)

const caveat = `NOT-OBSERVED means the kernel is fixed OR conntrack IPv6 defragmentation is not
active on it. It never means "safe": a vulnerable kernel that later enables a
stateful firewall rule (nftables/ip6tables ct state, Docker, firewalld, ...)
becomes exploitable. Confirm the kernel version against your vendor advisory.`

type report struct {
	Tool            string   `json:"tool"`
	Version         string   `json:"version"`
	CVE             string   `json:"cve"`
	Target          string   `json:"target"`
	Source          string   `json:"source"`
	Verdict         string   `json:"verdict"`
	Reason          string   `json:"reason"`
	LinuxHopLimit   bool     `json:"linux_hop_limit"`
	InitialHopLimit int      `json:"initial_hop_limit"`
	PacketsSent     int      `json:"packets_sent"`
	Steps           []string `json:"steps"`
	Caveat          string   `json:"caveat,omitempty"`
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("nfreasm6-check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dstS := fs.String("dst", "", "target: ONE IPv6 address; a link-local one needs its zone (fe80::1%eth0 or fe80::1%6)")
	pcapF := fs.String("pcap", "", "write the run's packets to this pcap file (LINKTYPE_RAW)")
	dumpF := fs.String("dump", "", "write the plan and the run's packets as JSON (replayable test fixture)")
	format := fs.String("format", "text", "output format: text or json")
	timeout := fs.Duration("timeout", 2*time.Second, "wait per step (500ms..10s)")
	routeOnly := fs.Bool("route-only", false, "print the egress (interface, source, next hop) and exit; sends nothing")
	showVer := fs.Bool("version", false, "print the version and exit")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "nfreasm6-check %s: read-only remote check for CVE-2026-157642 (one IPv6 host per run)\n\n", version)
		fmt.Fprintf(stderr, "usage: nfreasm6-check -dst <ipv6>[%%zone] [flags]\n\n")
		fs.PrintDefaults()
		fmt.Fprintf(stderr, "\nexit: 0 NOT-OBSERVED, 3 VULNERABLE-BEHAVIOUR, 4 INCONCLUSIVE, 1 not tested (local error), 2 usage\n")
		fmt.Fprintf(stderr, "Only test systems you are authorized to test.\n")
	}
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if *showVer {
		fmt.Fprintln(stdout, "nfreasm6-check", version)
		return 0
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "unexpected arguments:", fs.Args(), "(one target per run, given with -dst)")
		return exitUsage
	}
	if *format != "text" && *format != "json" {
		fmt.Fprintln(stderr, "-format must be text or json")
		return exitUsage
	}
	if *timeout < 500*time.Millisecond || *timeout > 10*time.Second {
		fmt.Fprintln(stderr, "-timeout must be between 500ms and 10s")
		return exitUsage
	}
	tg, err := parseTarget(*dstS, ifIndexByName)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return exitUsage
	}
	if isLocal(tg.ip) {
		fmt.Fprintf(stderr, "error: %s is an address of this host; test another host\n", tg.text)
		return exitUsage
	}
	if !nfreasm6.Supported {
		fmt.Fprintln(stderr, "not tested: this platform has no raw IPv6 transport (Linux and Windows only)")
		return exitError
	}
	if *routeOnly {
		e, err := nfreasm6.Egress(tg.ip, tg.zone)
		if err != nil {
			fmt.Fprintln(stderr, "egress refused:", err)
			return exitError
		}
		fmt.Fprintln(stdout, "egress:", e)
		return 0
	}

	tr, src, closeFn, err := nfreasm6.Open(tg.ip, tg.zone)
	if err != nil {
		fmt.Fprintln(stderr, "not tested:", err)
		return exitError
	}
	defer closeFn()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	plan := nfreasm6.NewPlan(src, tg.ip)
	obs := nfreasm6.Run(ctx, nfreasm6.Limit(tr), plan, nfreasm6.Options{ArmTimeout: *timeout})
	v := nfreasm6.Decide(obs)

	sent := 0
	for _, n := range obs.Sent {
		sent += n
	}
	rep := report{
		Tool: "nfreasm6-check", Version: version, CVE: "CVE-2026-157642",
		Target: tg.text, Source: src.String(),
		Verdict: v.Kind.String(), Reason: v.Reason,
		LinuxHopLimit: v.Linux, InitialHopLimit: v.InitialHopLimit,
		PacketsSent: sent, Steps: v.Steps,
	}
	if v.Kind == nfreasm6.NotObserved {
		rep.Caveat = caveat
	}
	if *format == "json" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		fmt.Fprintf(stdout, "target  %s (from %s), %d packets sent\n", rep.Target, rep.Source, sent)
		for _, s := range v.Steps {
			fmt.Fprintln(stdout, "  "+s)
		}
		fmt.Fprintf(stdout, "verdict %s\nreason  %s\n", rep.Verdict, rep.Reason)
		if rep.Caveat != "" {
			fmt.Fprintf(stdout, "\n%s\n", rep.Caveat)
		}
	}
	if *pcapF != "" {
		if err := writeFile(*pcapF, func(w io.Writer) error { return nfreasm6.WritePCAP(w, obs.Records) }); err != nil {
			fmt.Fprintln(stderr, "pcap:", err)
		}
	}
	if *dumpF != "" {
		if err := writeFile(*dumpF, func(w io.Writer) error {
			enc := json.NewEncoder(w)
			enc.SetIndent("", " ")
			return enc.Encode(struct {
				Plan    *nfreasm6.Plan
				Records []nfreasm6.Packet
				Verdict string
			}{plan, obs.Records, v.Kind.String()})
		}); err != nil {
			fmt.Fprintln(stderr, "dump:", err)
		}
	}
	switch v.Kind {
	case nfreasm6.Vulnerable:
		return exitVulnerable
	case nfreasm6.NotObserved:
		return exitNotObserved
	}
	return exitInconclusive
}

func writeFile(path string, fn func(io.Writer) error) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if err := fn(f); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
