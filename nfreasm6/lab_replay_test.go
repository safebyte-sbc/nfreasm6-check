// Copyright 2026 Safebyte Consulting S.R.L.
// SPDX-License-Identifier: Apache-2.0

package nfreasm6

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Live lab captures (QEMU/KVM VMs on an isolated point-to-point link, lab ULA
// addresses only, 2026-12-30): the plan of each run and every packet the run
// recorded (what it sent, every reply it attributed, every outgoing copy that
// differed from what it built). Kernels: mainline 6.12.122 (vulnerable) /
// 6.12.123 (fixed), 6.18.68 / 6.18.69, Ubuntu 6.8.0-155-generic (vulnerable).
// "conntrack" = `ct state established,related accept` in an inet input chain
// (nftables) or `ip6tables -m conntrack`; filters were nftables netdev ingress
// / output rules on the target.
type labCapture struct {
	Plan    *Plan
	Records []Packet
	Verdict string // what the probe binary decided at capture time
}

var labWant = map[string]Kind{
	"6.12.122-conntrack.json":                     Vulnerable,
	"6.12.122-ip6tables-conntrack.json":           Vulnerable,
	"6.12.122-conntrack-scanner-refragments.json": Vulnerable,
	"6.18.68-conntrack.json":                      Vulnerable,
	"6.18.68-conntrack-cold-neighbour.json":       Vulnerable,
	"ubuntu-6.8.0-155-conntrack.json":             Vulnerable,

	"6.12.123-conntrack.json":                     NotObserved,
	"6.12.123-conntrack-scanner-refragments.json": NotObserved,
	"6.18.69-conntrack.json":                      NotObserved,
	"6.18.69-conntrack-cold-neighbour.json":       NotObserved,
	"6.12.122-no-conntrack.json":                  NotObserved, // vulnerable kernel, defrag inactive
	"6.12.122-modules-loaded-no-rule.json":        NotObserved, // modules alone register no defrag hook
	"6.12.123-no-conntrack.json":                  NotObserved,
	"ubuntu-6.8.0-155-no-conntrack.json":          NotObserved,
	// Captured by the first build, which counted the scanner kernel's own
	// Neighbor Advertisement to the target as a rewritten probe
	// (INCONCLUSIVE then); the replies are echoes on both.
	"6.18.68-no-conntrack-scanner-NA.json": NotObserved,
	"6.18.69-no-conntrack-scanner-NA.json": NotObserved,

	"6.18.68-conntrack-drop-frag.json":          Inconclusive,
	"6.18.68-conntrack-drop-destopts.json":      Inconclusive,
	"6.18.68-conntrack-drop-combo.json":         Inconclusive,
	"6.18.68-conntrack-drop-out-paramprob.json": Inconclusive,
	"6.18.68-conntrack-drop-echo.json":          Inconclusive,
}

func TestLabCapturesDecide(t *testing.T) {
	files, _ := filepath.Glob("testdata/lab/*.json")
	if len(files) != len(labWant) {
		t.Fatalf("%d captures, %d expectations", len(files), len(labWant))
	}
	for _, f := range files {
		name := filepath.Base(f)
		t.Run(name, func(t *testing.T) {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			var c labCapture
			if err := json.Unmarshal(b, &c); err != nil {
				t.Fatal(err)
			}
			want, ok := labWant[name]
			if !ok {
				t.Fatalf("no expectation for %s", name)
			}
			v := Decide(Replay(c.Plan, c.Records))
			if v.Kind != want {
				t.Fatalf("decided %s (%s), want %s; steps %v", v.Kind, v.Reason, want, v.Steps)
			}
			if !strings.Contains(name, "scanner-NA") && c.Verdict != want.String() {
				t.Fatalf("capture-time verdict %s differs from %s", c.Verdict, want)
			}
			if want == Vulnerable && !v.Linux {
				t.Fatal("vulnerable capture without Linux hop limits")
			}
		})
	}
}
