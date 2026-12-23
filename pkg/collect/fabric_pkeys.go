// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// The layout is the one pkey_table() in rdma-core's
// infiniband-diags/smpquery.c prints: rows of eight keys, then the capacity.
var (
	pkeyRow      = regexp.MustCompile(`^ *([0-9]{1,5}):((?: 0x[0-9a-f]{4}){8})$`)
	pkeyCapacity = regexp.MustCompile(`^([0-9]{1,5}) pkeys capacity for this port$`)
)

// ParsePkeyTable returns the entries of a saved `smpquery pkeys` output,
// membership bit included. Output that is cut short or holds anything else is
// an error.
func ParsePkeyTable(data []byte) ([]uint16, error) {
	var keys []uint16
	capacity := -1
	for i, line := range strings.Split(string(data), "\n") {
		if line = strings.TrimRight(line, " \r"); line == "" {
			continue
		}
		if capacity >= 0 {
			return nil, fmt.Errorf("line %d comes after the capacity line", i+1)
		}
		if m := pkeyCapacity.FindStringSubmatch(line); m != nil {
			capacity, _ = strconv.Atoi(m[1])
			continue
		}
		m := pkeyRow.FindStringSubmatch(line)
		if m == nil {
			return nil, fmt.Errorf("line %d is not smpquery pkeys output", i+1)
		}
		if index, _ := strconv.Atoi(m[1]); index != len(keys) {
			return nil, fmt.Errorf("line %d: a row is missing", i+1)
		}
		for _, f := range strings.Fields(m[2]) {
			k, err := strconv.ParseUint(f, 0, 16)
			if err != nil {
				return nil, fmt.Errorf("line %d is not smpquery pkeys output", i+1)
			}
			keys = append(keys, uint16(k))
		}
	}
	// smpquery prints the capacity rounded up to a whole row.
	if capacity <= 0 || len(keys) != (capacity+7)/8*8 {
		return nil, errors.New("the table is incomplete (rows and the capacity line do not match)")
	}
	return keys, nil
}
