// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Parsers for the answers of the UFM REST API, after the NVIDIA UFM Enterprise
// REST API Guide v6.27.1. Each one keeps an allowlist of fields, and each kept
// value has a fixed shape (a GUID, a number, one of a few words), so no key,
// password, token or free text can pass into a saved file. What they return is
// also the format of the saved files. Problem texts never quote the input.

type ufmVersion struct {
	Release string `json:"ufm_release_version"`
}

// ufmMember is a port in a partition. A null or unreadable membership is nil.
type ufmMember struct {
	GUID       string  `json:"guid"`
	Membership *string `json:"membership"`
}

type ufmPartition struct {
	Guids []ufmMember `json:"guids"`
}

type ufmPort struct {
	GUID        string `json:"guid"`
	Name        string `json:"name"`
	Description string `json:"description"`
	SystemID    string `json:"systemID,omitempty"`
}

// ufmSystem is a switch, from GET resources/systems.
type ufmSystem struct {
	GUID string `json:"guid"`
	Type string `json:"type"`
}

const ufmSwitch = "switch"

// ufmSiteName is what a fault says when an answer holds site_name. UFM Prime
// merges several fabrics and adds it, which is not supported.
const ufmSiteName = "site_name in the answer (UFM Prime or multi-site), not supported"

// holdsSiteName reports a site_name field anywhere in an answer.
func holdsSiteName(data []byte) bool {
	var v any
	if json.Unmarshal(data, &v) != nil {
		return false // the decoder reports that
	}
	var walk func(any) bool
	walk = func(v any) bool {
		switch x := v.(type) {
		case map[string]any:
			for k, inner := range x {
				if strings.EqualFold(k, "site_name") || walk(inner) {
					return true
				}
			}
		case []any:
			return slices.ContainsFunc(x, walk)
		}
		return false
	}
	return walk(v)
}

// ufmPage is one page of GET resources/ports.
type ufmPage struct {
	Total, Filtered, Pages int
	Ports                  []ufmPort
}

// ufmSM is what is left of the subnet manager settings: the state of each key
// (zero, default or set), never its value.
type ufmSM struct {
	MKey        string `json:"m_key,omitempty"`
	SMKey       string `json:"sm_key,omitempty"`
	SAKey       string `json:"sa_key,omitempty"`
	Protection  *int   `json:"m_key_protection_level,omitempty"`
	PerPort     *bool  `json:"m_key_per_port,omitempty"`
	NoEnforce   *bool  `json:"no_partition_enforcement,omitempty"`
	PartEnforce string `json:"part_enforce,omitempty"`
}

const (
	ufmHostPort   = "Computer IB Port"
	ufmSwitchPort = "Switch IB Port"
	ufmAggregated = "Aggregated Port Object"
)

var (
	ufmVersionPattern  = regexp.MustCompile(`^[0-9]{1,3}(\.[0-9]{1,3}){1,3}(-[0-9]{1,6})?$`)
	ufmPortNamePattern = regexp.MustCompile(`^[0-9a-f]{1,16}_[0-9]{1,4}$`)
)

var errUFMShape = errors.New("the answer is not in the documented format")

var errUFMRepeated = errors.New("the answer repeats a key, so part of it would be lost")

// repeatedKey reports an object that holds a key twice. encoding/json keeps the
// last one without a word, and it matches struct fields whatever their case.
func repeatedKey(data []byte) bool {
	type level struct {
		keys  map[string]bool // nil in an array
		isKey bool            // the next string names a member
	}
	var stack []*level
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	for {
		tok, err := dec.Token()
		if err != nil {
			return false // the decoder has already accepted the input
		}
		var top *level
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		if key, ok := tok.(string); ok && top != nil && top.keys != nil && top.isKey {
			key = strings.ToLower(strings.ToUpper(key))
			if top.keys[key] {
				return true
			}
			top.keys[key], top.isKey = true, false
			continue
		}
		switch tok {
		case json.Delim('{'):
			stack = append(stack, &level{keys: map[string]bool{}, isKey: true})
			continue
		case json.Delim('['):
			stack = append(stack, &level{})
			continue
		case json.Delim('}'), json.Delim(']'):
			stack = stack[:len(stack)-1]
		}
		// A value has ended: in an object a key comes next.
		if len(stack) > 0 && stack[len(stack)-1].keys != nil {
			stack[len(stack)-1].isKey = true
		}
	}
}

// decodeOne reads exactly one JSON value, without repeated keys.
func decodeOne(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(v); err != nil {
		return errUFMShape
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errUFMShape
	}
	if repeatedKey(data) {
		return errUFMRepeated
	}
	return nil
}

// ufmGUID returns a GUID as 16 lower case hex digits.
func ufmGUID(s string) (string, bool) {
	s = strings.TrimPrefix(strings.ToLower(s), "0x")
	if len(s) == 0 || len(s) > 16 {
		return "", false
	}
	n, err := strconv.ParseUint(s, 16, 64)
	if err != nil || n == 0 {
		return "", false
	}
	return formatGUID(n)[2:], true
}

// problems collects each kind of fault once.
type problems []string

func (p *problems) add(text string) {
	for _, have := range *p {
		if have == text {
			return
		}
	}
	*p = append(*p, text)
}

func ufmSanitizeVersion(data []byte) (ufmVersion, error) {
	var v ufmVersion
	if err := decodeOne(data, &v); err != nil || !ufmVersionPattern.MatchString(v.Release) {
		return ufmVersion{}, errors.New("the answer holds no ufm_release_version that reads as a version")
	}
	return v, nil
}

// ufmSanitizePkeys reads GET resources/pkeys?guids_data=true, keyed by P_Key.
func ufmSanitizePkeys(data []byte) (map[string]ufmPartition, []string, error) {
	var raw map[string]*struct {
		Guids *[]struct {
			GUID       string `json:"guid"`
			Membership any    `json:"membership"`
		} `json:"guids"`
	}
	if err := decodeOne(data, &raw); err != nil {
		return nil, nil, err
	}
	if raw == nil {
		return nil, nil, errUFMShape
	}
	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := map[string]ufmPartition{}
	var bad problems
	if holdsSiteName(data) {
		bad.add(ufmSiteName)
	}
	for _, k := range keys {
		hex, ok := strings.CutPrefix(strings.ToLower(k), "0x")
		pkey, err := strconv.ParseUint(hex, 16, 16)
		if !ok || err != nil || pkey == 0 || pkey > 0x7fff {
			bad.add("a partition has no readable P_Key")
			continue
		}
		name := "0x" + strconv.FormatUint(pkey, 16)
		entry := raw[k]
		if entry == nil || entry.Guids == nil {
			bad.add("partition " + name + " comes without its members")
			continue
		}
		if _, twice := out[name]; twice {
			bad.add("partition " + name + " is listed twice")
		}
		part := ufmPartition{Guids: append([]ufmMember{}, out[name].Guids...)}
		for _, m := range *entry.Guids {
			guid, ok := ufmGUID(m.GUID)
			if !ok {
				bad.add("a member has no readable GUID")
				continue
			}
			member := ufmMember{GUID: guid}
			switch v := m.Membership.(type) {
			case nil:
			case string:
				if v == "full" || v == "limited" {
					member.Membership = &v
				} else {
					bad.add("a member has an unknown membership")
				}
			default:
				bad.add("a member has an unknown membership")
			}
			part.Guids = append(part.Guids, member)
		}
		out[name] = part
	}
	return out, bad, nil
}

// cleanPort keeps a port only when its GUID and name have the expected shape.
// An unknown description becomes "other", which is treated like a host port.
func cleanPort(p ufmPort) (ufmPort, bool) {
	guid, ok := ufmGUID(p.GUID)
	name := strings.TrimPrefix(strings.ToLower(p.Name), "0x")
	if !ok || !ufmPortNamePattern.MatchString(name) {
		return ufmPort{}, false
	}
	if p.Description != ufmHostPort && p.Description != ufmSwitchPort && p.Description != ufmAggregated {
		p.Description = "other"
	}
	system, _ := ufmGUID(p.SystemID)
	return ufmPort{GUID: guid, Name: name, Description: p.Description, SystemID: system}, true
}

func cleanPorts(in []ufmPort, bad *problems) []ufmPort {
	out := make([]ufmPort, 0, len(in))
	for _, p := range in {
		if c, ok := cleanPort(p); ok {
			out = append(out, c)
		} else {
			bad.add("a port has no readable GUID and name")
		}
	}
	return out
}

// ufmSanitizePage reads one page of GET resources/ports.
func ufmSanitizePage(data []byte) (ufmPage, []string, error) {
	var raw struct {
		Total    *int       `json:"total_resources"`
		Filtered *int       `json:"filtered_resources"`
		Pages    *int       `json:"num_of_pages"`
		Data     *[]ufmPort `json:"data"`
	}
	if err := decodeOne(data, &raw); err != nil || raw.Total == nil || raw.Filtered == nil || raw.Pages == nil || raw.Data == nil {
		return ufmPage{}, nil, errors.New("the answer is not a page of the documented format")
	}
	var bad problems
	if holdsSiteName(data) {
		bad.add(ufmSiteName)
	}
	return ufmPage{Total: *raw.Total, Filtered: *raw.Filtered, Pages: *raw.Pages, Ports: cleanPorts(*raw.Data, &bad)}, bad, nil
}

// ufmSanitizeSystems reads GET resources/systems?type=switch and keeps the
// systems UFM calls a switch, whatever else the answer holds.
func ufmSanitizeSystems(data []byte) ([]ufmSystem, []string, error) {
	var raw []ufmSystem
	if err := decodeOne(data, &raw); err != nil {
		return nil, nil, err
	}
	if raw == nil {
		return nil, nil, errUFMShape
	}
	out := []ufmSystem{}
	var bad problems
	if holdsSiteName(data) {
		bad.add(ufmSiteName)
	}
	for _, s := range raw {
		if !strings.EqualFold(s.Type, ufmSwitch) {
			continue
		}
		guid, ok := ufmGUID(s.GUID)
		if !ok {
			bad.add("a switch has no readable GUID")
			continue
		}
		out = append(out, ufmSystem{GUID: guid, Type: ufmSwitch})
	}
	return out, bad, nil
}

// ufmEnforce are the values of part_enforce.
var ufmEnforce = []string{"both", "in", "out", "off"}

// ufmAskSetting reads the answer to GET app/smconf?param_name=name into sm.
// The guide says the answer is "the value of the key" and shows no example, so
// the bare value and an object holding the name are both read. Nothing but that
// one setting is taken from it.
func ufmAskSetting(sm *ufmSM, name string, data []byte) []string {
	// The enforcement setting may also come as a word without quotes.
	if word := strings.TrimSpace(string(data)); name == "part_enforce" && slices.Contains(ufmEnforce, strings.ToLower(word)) {
		sm.PartEnforce = strings.ToLower(word)
		return nil
	}
	var v any
	if err := decodeOne(data, &v); err != nil {
		return []string{name + ": " + err.Error()}
	}
	if object, ok := v.(map[string]any); ok {
		if v, ok = object[name]; !ok {
			return nil
		}
	}
	one, err := json.Marshal(map[string]any{name: v})
	if err != nil {
		return []string{name + " could not be read"}
	}
	got, bad, err := ufmSanitizeSMConf(one)
	if err != nil {
		return []string{name + " could not be read"}
	}
	switch name {
	case "m_key_protection_level":
		sm.Protection = got.Protection
	case "part_enforce":
		sm.PartEnforce = got.PartEnforce
	}
	return bad
}

// ufmSanitizeSMConf reads GET app/smconf?param_name. The answer holds the
// fabric's keys; only their state leaves this function.
func ufmSanitizeSMConf(data []byte) (ufmSM, []string, error) {
	var raw map[string]any
	if err := decodeOne(data, &raw); err != nil || raw == nil {
		return ufmSM{}, nil, errUFMShape
	}
	var sm ufmSM
	var bad problems
	number := func(name string) (uint64, bool) {
		v, present := raw[name]
		if !present {
			return 0, false
		}
		var n uint64
		var err error
		switch x := v.(type) {
		case string:
			n, err = strconv.ParseUint(x, 0, 64)
		case json.Number:
			n, err = strconv.ParseUint(x.String(), 10, 64)
		default:
			err = errUFMShape
		}
		if err != nil {
			bad.add(name + " could not be read")
			return 0, false
		}
		return n, true
	}
	flag := func(name string) *bool {
		v, present := raw[name]
		if !present {
			return nil
		}
		switch x := v.(type) {
		case bool:
			return &x
		case string:
			if strings.EqualFold(x, "true") || strings.EqualFold(x, "false") {
				b := strings.EqualFold(x, "true")
				return &b
			}
		}
		bad.add(name + " could not be read")
		return nil
	}
	state := func(name string, hasDefault bool) string {
		n, ok := number(name)
		switch {
		case !ok:
			return ""
		case n == 0:
			return "zero"
		case n == 1 && hasDefault:
			return "default"
		}
		return "set"
	}
	sm.MKey = state("m_key", false)
	sm.SMKey = state("sm_key", true)
	sm.SAKey = state("sa_key", true)
	if n, ok := number("m_key_protection_level"); ok {
		if n <= 3 {
			level := int(n)
			sm.Protection = &level
		} else {
			bad.add("m_key_protection_level could not be read")
		}
	}
	sm.PerPort = flag("m_key_per_port")
	sm.NoEnforce = flag("no_partition_enforcement")
	if v, present := raw["part_enforce"]; present {
		s, _ := v.(string)
		if s = strings.ToLower(s); slices.Contains(ufmEnforce, s) {
			sm.PartEnforce = s
		} else {
			bad.add("part_enforce could not be read")
		}
	}
	return sm, bad, nil
}
