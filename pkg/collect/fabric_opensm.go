// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
)

// Option names, defaults and the way values are read come from
// opensm/osm_subnet.c (opt_tbl, osm_subn_set_default_opt,
// osm_subn_parse_conf_file and osm_subn_verify_config) and
// include/opensm/osm_base.h.
//
// A key value is looked at here and nowhere else. It is turned into a
// KeyState and dropped: nothing in this file may store it, return it, hash it
// or put it in an error.

// KeyState is all GPUWarden says about a key.
type KeyState string

// The states. For m_key the default is zero, so KeyDefault is not used.
const (
	KeyZero    KeyState = "zero"
	KeyDefault KeyState = "default" // 1, the upstream sm_key and sa_key default
	KeySet     KeyState = "set"
	KeyUnknown KeyState = "unreadable"
)

// OpenSMSettings are the protection settings of an opensm.conf, with defaults
// filled in for absent options.
type OpenSMSettings struct {
	MKey, SMKey, SAKey KeyState
	Protection         int    // m_key_protection_level
	Enforce            string // both, in, out or off
	// Absent names the protection options the file does not set.
	Absent []string
	// DefaultFile is partition_config_file when it is an absolute path to a
	// partitions.conf, which the saved file is taken to be a copy of.
	// PartitionFile is any other value.
	DefaultFile, PartitionFile string
	Gaps                       []string
}

// maxOpenSMLine is below the 1023 bytes OpenSM reads at a time.
const maxOpenSMLine = 1022

var openSMKey = regexp.MustCompile(`^[A-Za-z0-9_]+$`)

// oneOldDefault is 1 as OpenSM 3.2.1 and older sent it from a little endian
// host.
const oneOldDefault = 0x0100000000000000

func opensmNumber(s string) (uint64, bool) {
	if strings.Contains(s, "_") || strings.HasPrefix(s, "0b") || strings.HasPrefix(s, "0B") ||
		strings.HasPrefix(s, "0o") || strings.HasPrefix(s, "0O") {
		return 0, false // forms strtoull does not take
	}
	n, err := strconv.ParseUint(s, 0, 64)
	return n, err == nil
}

// ParseOpenSMConf reads an opensm.conf as OpenSM does: "name value" lines,
// '#' comments, the last valid value of an option wins.
func ParseOpenSMConf(data []byte) (*OpenSMSettings, error) {
	s := &OpenSMSettings{MKey: KeyZero, SMKey: KeyDefault, SAKey: KeyDefault, Enforce: "both"}
	bad := map[string]bool{} // options with a value OpenSM rejects
	enforce, noEnforce := "both", false
	known := 0
	seen := map[string]bool{}
	for i, line := range strings.Split(string(data), "\n") {
		if len(line) > maxOpenSMLine {
			return nil, fmt.Errorf("line %d is too long", i+1)
		}
		line, _, _ = strings.Cut(line, "#")
		line = strings.Trim(line, " \t\r")
		if line == "" {
			continue
		}
		name, value := line, ""
		if j := strings.IndexAny(line, " \t"); j >= 0 {
			name, value = line[:j], strings.Trim(line[j+1:], " \t\r")
		}
		if !openSMKey.MatchString(name) {
			return nil, fmt.Errorf("line %d is not a \"name value\" line, so this is not an opensm.conf", i+1)
		}
		if openSMOptions[name] {
			known++
		}
		seen[name] = true
		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
			value = value[1 : len(value)-1]
		}
		key := func(state *KeyState) {
			n, ok := opensmNumber(value)
			switch {
			case !ok:
				bad[name] = true
				return
			case n == 0:
				*state = KeyZero
			case name != "m_key" && (n == 1 || n == oneOldDefault):
				*state = KeyDefault
			default:
				*state = KeySet
			}
		}
		switch name {
		case "partition_config_file":
			s.PartitionFile = value
		case "m_key":
			key(&s.MKey)
		case "sm_key":
			key(&s.SMKey)
		case "sa_key":
			key(&s.SAKey)
		case "m_key_protection_level":
			if n, ok := opensmNumber(value); ok && n <= 255 {
				s.Protection = int(n)
				if s.Protection > 3 {
					s.Protection = 2
				}
			} else {
				bad[name] = true
			}
		case "part_enforce":
			switch value {
			case "both", "in", "out", "off":
				enforce = value
			default:
				bad[name] = true
			}
		case "no_partition_enforcement":
			noEnforce = value == "TRUE" // anything else is false to OpenSM
			if value != "TRUE" && value != "FALSE" {
				bad[name] = true
			}
		}
	}
	if known == 0 {
		return nil, errors.New("the file sets no option OpenSM knows, so it is not an opensm.conf")
	}
	switch f := s.PartitionFile; {
	case f == "(null)":
		s.PartitionFile = ""
	case path.IsAbs(f) && path.Base(f) == "partitions.conf":
		s.DefaultFile, s.PartitionFile = f, ""
	}
	for _, name := range []string{"m_key", "m_key_protection_level", "sm_key", "sa_key"} {
		if !seen[name] {
			s.Absent = append(s.Absent, name)
		}
	}
	s.Enforce = enforce
	if noEnforce {
		s.Enforce = "off"
	}
	for _, name := range []string{"m_key", "sm_key", "sa_key", "m_key_protection_level", "part_enforce", "no_partition_enforcement"} {
		if bad[name] {
			s.Gaps = append(s.Gaps, name+" has a value that cannot be read")
		}
	}
	// What a rejected value leaves in place is not judged.
	if bad["m_key"] {
		s.MKey = KeyUnknown
	}
	if bad["sm_key"] {
		s.SMKey = KeyUnknown
	}
	if bad["sa_key"] {
		s.SAKey = KeyUnknown
	}
	if bad["m_key_protection_level"] {
		s.Protection = -1
	}
	if bad["part_enforce"] && !noEnforce {
		s.Enforce = ""
	}
	return s, nil
}
