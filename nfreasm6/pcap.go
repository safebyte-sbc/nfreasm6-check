// Copyright 2026 Safebyte Consulting S.R.L.
// SPDX-License-Identifier: Apache-2.0

package nfreasm6

import (
	"encoding/binary"
	"io"
)

// WritePCAP writes the run's packets as a classic pcap (LINKTYPE_RAW, the
// IPv6 header first) for evidence and write-ups.
func WritePCAP(w io.Writer, recs []Packet) error {
	h := make([]byte, 24)
	binary.LittleEndian.PutUint32(h[0:], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(h[4:], 2)
	binary.LittleEndian.PutUint16(h[6:], 4)
	binary.LittleEndian.PutUint32(h[16:], 65535)
	binary.LittleEndian.PutUint32(h[20:], 101) // LINKTYPE_RAW
	if _, err := w.Write(h); err != nil {
		return err
	}
	for _, r := range recs {
		rh := make([]byte, 16)
		binary.LittleEndian.PutUint32(rh[0:], uint32(r.At.Unix()))
		binary.LittleEndian.PutUint32(rh[4:], uint32(r.At.Nanosecond()/1000))
		binary.LittleEndian.PutUint32(rh[8:], uint32(len(r.Data)))
		binary.LittleEndian.PutUint32(rh[12:], uint32(len(r.Data)))
		if _, err := w.Write(rh); err != nil {
			return err
		}
		if _, err := w.Write(r.Data); err != nil {
			return err
		}
	}
	return nil
}
