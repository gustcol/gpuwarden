// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package attest

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const maxPolicyFile = 64 << 10

// Policy holds the floors and expected values of one verification. It can
// only add requirements, except for allowVlek and allowMigrationAgent.
type Policy struct {
	Version int           `json:"version"`
	MaxAge  string        `json:"maxAge"`
	SNP     *SNPPolicy    `json:"snp"`
	NVIDIA  *NVIDIAPolicy `json:"nvidia"`

	maxAge time.Duration
	file   *File
}

// SNPPolicy is the snp section.
type SNPPolicy struct {
	Product             string    `json:"product"`
	MinTCB              *TCBFloor `json:"minTcb"`
	MinFirmware         string    `json:"minFirmware"`
	Measurements        []string  `json:"measurements"`
	HostData            []string  `json:"hostData"`
	IDKeyDigests        []string  `json:"idKeyDigests"`
	AuthorKeyDigests    []string  `json:"authorKeyDigests"`
	VMPL                *int      `json:"vmpl"`
	AllowSMT            *bool     `json:"allowSmt"`
	RequireSingleSocket bool      `json:"requireSingleSocket"`
	AllowMigrationAgent bool      `json:"allowMigrationAgent"`
	AllowVLEK           bool      `json:"allowVlek"`
	CSPIDs              []string  `json:"cspIds"`
	RequirePlatform     []string  `json:"requirePlatform"`

	minFirmware *firmware
}

// TCBFloor is the lowest accepted version of each component.
type TCBFloor struct {
	FMC        *uint8 `json:"fmc"`
	Bootloader *uint8 `json:"bootloader"`
	TEE        *uint8 `json:"tee"`
	SNP        *uint8 `json:"snp"`
	Microcode  *uint8 `json:"microcode"`
}

// NVIDIAPolicy is the nvidia section.
type NVIDIAPolicy struct {
	GPUs             *int     `json:"gpus"`
	HWModels         []string `json:"hwModels"`
	MinDriverVersion string   `json:"minDriverVersion"`
	MinVBIOSVersion  string   `json:"minVbiosVersion"`
}

// LoadPolicy reads a JSON policy. An unknown or repeated field is an error, so
// a typo cannot drop a requirement.
func LoadPolicy(path string) (Policy, error) {
	var p Policy
	data, err := readFile(path, maxPolicyFile)
	if err != nil {
		return p, fmt.Errorf("policy: %w", err)
	}
	doc, err := parseObject(data)
	if err != nil {
		return p, fmt.Errorf("policy: %w", err)
	}
	if err := exactKeys(doc); err != nil {
		return p, fmt.Errorf("policy: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return p, fmt.Errorf("policy: %w", err)
	}
	if err := p.check(); err != nil {
		return Policy{}, fmt.Errorf("policy: %w", err)
	}
	var seen []File
	record(&seen, "policy", path, data)
	p.file = &seen[0]
	return p, nil
}

var policyKeys = []string{
	"version", "maxAge", "snp", "nvidia",
	"product", "minTcb", "minFirmware", "measurements", "hostData", "idKeyDigests", "authorKeyDigests", "vmpl",
	"allowSmt", "requireSingleSocket", "allowMigrationAgent", "allowVlek", "cspIds", "requirePlatform",
	"fmc", "bootloader", "tee", "microcode",
	"gpus", "hwModels", "minDriverVersion", "minVbiosVersion",
}

var plainNumber = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)

// exactKeys refuses a key written in another case, which encoding/json would
// accept, values that would read as "no requirement" (null, an empty text and
// an empty list) and numbers such as -0 or 1e0.
func exactKeys(v any) error {
	switch v := v.(type) {
	case map[string]any:
		for k, inner := range v {
			if !slices.Contains(policyKeys, k) {
				return fmt.Errorf("unknown field %s", value(k))
			}
			if err := exactKeys(inner); err != nil {
				return err
			}
		}
	case []any:
		if len(v) == 0 {
			return errors.New("a list is empty: leave the field out instead")
		}
		for _, inner := range v {
			if err := exactKeys(inner); err != nil {
				return err
			}
		}
	case json.Number:
		if !plainNumber.MatchString(v.String()) {
			return fmt.Errorf("the number %s is not a plain whole number", value(v.String()))
		}
	case nil:
		return errors.New("a value is null: leave the field out instead")
	case string:
		if v == "" {
			return errors.New("a text is empty: leave the field out instead")
		}
	}
	return nil
}

func (p *Policy) check() error {
	if p.Version != 1 {
		return errors.New("version must be 1")
	}
	if p.MaxAge != "" {
		d, err := time.ParseDuration(p.MaxAge)
		if err != nil || d <= 0 {
			return errors.New("maxAge must be a positive duration such as 30m")
		}
		p.maxAge = d
	}
	if s := p.SNP; s != nil {
		if s.Product != "" && !slices.Contains([]string{"Milan", "Genoa", "Turin"}, s.Product) {
			return errors.New("snp.product must be Milan, Genoa or Turin")
		}
		if m := s.MinTCB; m != nil && *m == (TCBFloor{}) {
			return errors.New("snp.minTcb is empty")
		}
		if s.MinFirmware != "" {
			parts, ok := version(s.MinFirmware, 10)
			wrong := errors.New("snp.minFirmware must be major.minor.build in decimal, such as 1.55.29")
			if !ok || len(parts) != 3 {
				return wrong
			}
			major, minor, build := parts[0], parts[1], parts[2]
			if major > math.MaxUint8 || minor > math.MaxUint8 || build > math.MaxUint8 {
				return wrong
			}
			s.minFirmware = &firmware{major: uint8(major), minor: uint8(minor), build: uint8(build)}
		}
		if s.VMPL != nil && (*s.VMPL < 0 || *s.VMPL > 3) {
			return errors.New("snp.vmpl must be 0 to 3")
		}
		for name, list := range map[string]struct {
			values []string
			size   int
		}{"measurements": {s.Measurements, 48}, "hostData": {s.HostData, 32}, "idKeyDigests": {s.IDKeyDigests, 48}, "authorKeyDigests": {s.AuthorKeyDigests, 48}} {
			for _, v := range list.values {
				if raw, err := hex.DecodeString(v); err != nil || len(raw) != list.size {
					return fmt.Errorf("snp.%s: each value is %d hex digits", name, 2*list.size)
				}
			}
		}
		if len(s.CSPIDs) > 0 && !s.AllowVLEK {
			return errors.New("snp.cspIds is about VLEK reports and needs allowVlek")
		}
		for _, name := range s.RequirePlatform {
			if _, ok := platformBits[name]; !ok {
				return fmt.Errorf("snp.requirePlatform: unknown feature %s", value(name))
			}
		}
	}
	if n := p.NVIDIA; n != nil {
		if n.GPUs != nil && (*n.GPUs < 1 || *n.GPUs > maxDevices) {
			return fmt.Errorf("nvidia.gpus must be 1 to %d", maxDevices)
		}
		if _, ok := version(n.MinDriverVersion, 10); n.MinDriverVersion != "" && !ok {
			return errors.New("nvidia.minDriverVersion must be a version such as 550.90.07")
		}
		if _, ok := version(n.MinVBIOSVersion, 16); n.MinVBIOSVersion != "" && !ok {
			return errors.New("nvidia.minVbiosVersion must be a version such as 96.00.9F.00.01")
		}
	}
	return nil
}

// version splits a dotted version whose parts are numbers in the base.
func version(s string, base int) ([]uint64, bool) {
	var out []uint64
	for _, part := range strings.Split(s, ".") {
		n, err := strconv.ParseUint(part, base, 32)
		if err != nil || len(out) == 8 {
			return nil, false
		}
		out = append(out, n)
	}
	return out, true
}
