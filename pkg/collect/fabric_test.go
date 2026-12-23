// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func readTestdata(t testing.TB, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "fabric", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// The P_Key tables here were written by smpquery against OpenSM 3.3.23 on
// ibsim, with partitions-quirks.conf loaded. The parser must give the same
// membership OpenSM did.
func TestPartitionsMatchOpenSM(t *testing.T) {
	p, err := ParsePartitionsConf(readTestdata(t, "partitions-quirks.conf"))
	if err != nil {
		t.Fatal(err)
	}
	for guid, file := range map[uint64]string{
		0x100001: "smpquery-pkeys-quirks-sm01.txt",
		0x100003: "smpquery-pkeys-quirks-node01.txt",
		0x100005: "smpquery-pkeys-quirks-node02.txt",
	} {
		keys, err := ParsePkeyTable(readTestdata(t, file))
		if err != nil {
			t.Fatal(err)
		}
		want := map[uint16]bool{}
		for _, k := range keys {
			if k != 0 {
				want[k] = true
			}
		}
		got := map[uint16]bool{}
		for _, part := range p.List {
			m := part.Membership(guid)
			if guid == 0x100001 && part.PKey == 0x7fff {
				m = FullMember // SELF: the file does not give the SM's GUID
			}
			switch m {
			case FullMember:
				got[part.PKey|0x8000] = true
			case LimitedMember:
				got[part.PKey] = true
			}
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("guid %#x: parser says %v, OpenSM wrote %v", guid, got, want)
		}
	}
}

func TestParsePartitionsConf(t *testing.T) {
	const tenant = 0x10
	def := func(t *testing.T, in string) *Partitions {
		t.Helper()
		p, err := ParsePartitionsConf([]byte(in))
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		return p
	}
	member := func(p *Partitions, pkey uint16) Membership {
		for _, part := range p.List {
			if part.PKey == pkey {
				return part.Membership(tenant)
			}
		}
		return NotMember
	}
	for in, want := range map[string]Membership{
		"Default=0x7fff : ALL=limited, SELF=full ;":           LimitedMember,
		"Default=0x7fff : ALL=full ;":                         FullMember,
		"Default=0x7fff : ALL_CAS=both ;":                     FullMember,
		"Default=0x7fff : ALL_SWITCHES=full ;":                LimitedMember,
		"Default=0x7fff : ALL ;":                              LimitedMember,
		"Default=0x7fff, defmember=full : ALL ;":              FullMember,
		"Default=0xffff : 0x10=full ;":                        FullMember,
		"0x7fff : 0x10=full ;":                                FullMember,
		"Default : 0x10=full ;":                               FullMember,
		"Default=0x7fff : 0x10=full, ALL=limited ;":           LimitedMember,
		"Default=0x7fff : ALL=full ; Default : 16=limited ;":  LimitedMember,
		"# only a comment\n":                                  FullMember, // OpenSM falls back
		"":                                                    FullMember,
		"Other=2 : 0x10 ;":                                    LimitedMember,
		"Default=0x7fff : mgid=ff12:401b::16 # x\n ALL=full;": FullMember,
	} {
		if got := member(def(t, in), 0x7fff); got != want {
			t.Errorf("%q: membership %v, want %v", in, got, want)
		}
	}
	if p := def(t, ""); !p.Empty {
		t.Error("an empty file is not marked empty")
	}
	// Accepted by OpenSM but not understood: judged as OpenSM does, and the
	// scan is incomplete.
	for _, in := range []string{
		"Default=0x7fff : 0x10=fulll ;",
		"Default=0x7fff, nonsense : ALL ;",
		"Default=0x7fff, defmember=most : ALL ;",
	} {
		if p := def(t, in); len(p.Gaps) == 0 {
			t.Errorf("%q: no gap recorded", in)
		}
	}
}

func TestParsePartitionsConfRejects(t *testing.T) {
	for _, in := range []string{
		"ALL=full ;",
		"Default=0x7fff : node01=full ;",
		"Default=zz : ALL ;",
		"Default=0x10000 : ALL ;",
		"A=1 : 0x1\nB=2 : 0x2 ;",
		"Default=0x7fff : ALL=full ;\r\n",
		"Default=0x7fff : ALL ;\x00",
		";",
		"Default=0x7fff : ALL, " + strings.Repeat("0x1,", 2000) + " ;",
	} {
		if _, err := ParsePartitionsConf([]byte(in)); err == nil {
			t.Errorf("%.60q: no error", in)
		}
	}
}

func TestParsePkeyTableRejects(t *testing.T) {
	good := string(readTestdata(t, "smpquery-pkeys-quirks-node01.txt"))
	if keys, err := ParsePkeyTable([]byte(good)); err != nil || len(keys) != 64 {
		t.Fatalf("real output: %d keys, %v", len(keys), err)
	}
	lines := strings.SplitAfter(good, "\n")
	for name, in := range map[string]string{
		"empty":          "",
		"no capacity":    strings.Join(lines[:8], ""),
		"missing row":    strings.Join(append(append([]string{}, lines[:3]...), lines[4:]...), ""),
		"error text":     "smpquery: iberror: failed: operation pkeys: pkey table query failed\n",
		"extra text":     good + "warning\n",
		"short row":      "   0: 0xffff\n8 pkeys capacity for this port\n",
		"huge capacity":  "99999999999 pkeys capacity for this port\n",
		"capacity alone": "64 pkeys capacity for this port\n",
	} {
		if _, err := ParsePkeyTable([]byte(in)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestParseOpenSMConf(t *testing.T) {
	s, err := ParseOpenSMConf(readTestdata(t, "opensm-generated-excerpt.conf"))
	if err != nil {
		t.Fatal(err)
	}
	want := OpenSMSettings{MKey: KeyZero, SMKey: KeyDefault, SAKey: KeyDefault, Enforce: "both", DefaultFile: "/etc/opensm/partitions.conf"}
	if !reflect.DeepEqual(*s, want) {
		t.Errorf("generated file: %+v", *s)
	}
	// Absent options mean the defaults.
	s, err = ParseOpenSMConf([]byte("sm_priority 14\n"))
	if err != nil || len(s.Absent) != 4 {
		t.Fatalf("minimal file: %+v %v", s, err)
	}
	s.Absent, want.DefaultFile = nil, ""
	if !reflect.DeepEqual(*s, want) {
		t.Errorf("minimal file: %+v %v", s, err)
	}
	for in, check := range map[string]func(*OpenSMSettings) bool{
		"m_key 0x0\nsm_key 0\nsa_key 0\n":   func(s *OpenSMSettings) bool { return s.SMKey == KeyZero && s.SAKey == KeyZero },
		"sm_key 0x0100000000000000\n":       func(s *OpenSMSettings) bool { return s.SMKey == KeyDefault },
		"m_key '0x12' # x\nsa_key \"77\"\n": func(s *OpenSMSettings) bool { return s.MKey == KeySet && s.SAKey == KeySet },
		"m_key 0x12\nm_key 0\n":             func(s *OpenSMSettings) bool { return s.MKey == KeyZero },
		"m_key_protection_level 7\n":        func(s *OpenSMSettings) bool { return s.Protection == 2 },
		"no_partition_enforcement TRUE\n":   func(s *OpenSMSettings) bool { return s.Enforce == "off" },
		"part_enforce in\n":                 func(s *OpenSMSettings) bool { return s.Enforce == "in" },
		"sm_priority 1\n":                   func(s *OpenSMSettings) bool { return len(s.Gaps) == 0 },
	} {
		s, err := ParseOpenSMConf([]byte(in))
		if err != nil || !check(s) {
			t.Errorf("%q: %+v %v", in, s, err)
		}
	}
	for _, in := range []string{
		"m_key 0xSECRET\n", "sm_key\n", "sa_key -1\n", "sm_key = 0x5\n", "m_key=0x5\nguid 0\n",
		"m_key 99999999999999999999999\n", "m_key_protection_level high\n",
		"part_enforce maybe\n", "no_partition_enforcement true\n",
	} {
		s, err := ParseOpenSMConf([]byte(in))
		if err == nil && len(s.Gaps) == 0 {
			t.Errorf("%q: accepted without a gap", in)
		}
		if said := fmt.Sprintf("%v %+v", err, s); strings.Contains(said, "SECRET") || strings.Contains(said, "0x5") {
			t.Errorf("%q: the value is in %q", in, said)
		}
	}
	for _, in := range []string{"", "# nothing\n", "[global]\nsm_key 1\n", "m_key " + strings.Repeat("1", 2000)} {
		if _, err := ParseOpenSMConf([]byte(in)); err == nil {
			t.Errorf("%.40q: no error", in)
		}
	}
}

func TestParseTenantsRejects(t *testing.T) {
	const secret = "m_key 0x5ec2e75ec2e75ec2"
	for _, in := range []string{
		"", "tenants: {}", secret, "tenants:\n  a:\n    - guid: " + secret,
		"tenants:\n  a:\n    - guid: 0x0\n",
		"tenants:\n  a:\n    - pkeys: smpquery-pkeys-x.txt\n",
		"tenants:\n  a:\n    - guid: 0x1\n  b:\n    - guid: 0x1\n",
		"tenants:\n  a:\n    - guid: 0x1\n      pkeys: ../smpquery-pkeys-x.txt\n",
		"tenants:\n  a:\n    - guid: 0x1\nextra: 1\n",
		"tenants:\n  a:\n    - guid: 0x1\n---\ntenants: {}\n",
	} {
		_, err := ParseTenants([]byte(in))
		if err == nil {
			t.Errorf("%q: no error", in)
		} else if strings.Contains(err.Error(), "5ec2e7") {
			t.Errorf("%q: the error quotes the file: %v", in, err)
		}
	}
}

// Missing and unusable input never reads as clean.
func TestFabricFromDirGaps(t *testing.T) {
	good := map[string]string{}
	entries, err := os.ReadDir("../../test/fixtures/fabric/good")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join("../../test/fixtures/fabric/good", e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		good[e.Name()] = string(data)
	}
	scan := func(t *testing.T, change func(map[string]string)) *Result {
		t.Helper()
		dir := t.TempDir()
		files := map[string]string{}
		for k, v := range good {
			files[k] = v
		}
		change(files)
		for name, content := range files {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		res, err := FabricFromDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if res := scan(t, func(map[string]string) {}); len(res.NotCollected) != 0 {
		t.Fatalf("good fixture has gaps: %v", res.Details)
	}
	for name, change := range map[string]func(map[string]string){
		"no partitions.conf": func(f map[string]string) { delete(f, FabricFilePartitions) },
		"no opensm.conf":     func(f map[string]string) { delete(f, FabricFileOpenSM) },
		"no tenants.yaml":    func(f map[string]string) { delete(f, FabricFileTenants) },
		"missing table":      func(f map[string]string) { delete(f, "smpquery-pkeys-node01.txt") },
		"unlisted table":     func(f map[string]string) { f["smpquery-pkeys-node09.txt"] = f["smpquery-pkeys-node01.txt"] },
		"bad table":          func(f map[string]string) { f["smpquery-pkeys-node01.txt"] = "refused\n" },
		"bad partitions":     func(f map[string]string) { f[FabricFilePartitions] = "nonsense\n" },
		"empty partitions":   func(f map[string]string) { f[FabricFilePartitions] = "" },
		"unknown GUID":       func(f map[string]string) { f[FabricFilePartitions] += "X=0x20 : 0x999=full ;\n" },
		"too large":          func(f map[string]string) { f[FabricFileOpenSM] = "# " + strings.Repeat("x", 2<<20) },
	} {
		t.Run(name, func(t *testing.T) {
			if res := scan(t, change); len(res.NotCollected) == 0 {
				t.Error("no gap recorded")
			}
		})
	}
}

func FuzzParsePartitionsConf(f *testing.F) {
	f.Add(readTestdata(f, "partitions-quirks.conf"))
	f.Add([]byte("A=1,ipoib,sl=1 : mgid=ff12::1,Q_Key=1 \n ALL=full;;"))
	f.Fuzz(func(t *testing.T, data []byte) { _, _ = ParsePartitionsConf(data) })
}

func FuzzParsePkeyTable(f *testing.F) {
	f.Add(readTestdata(f, "smpquery-pkeys-quirks-node01.txt"))
	f.Fuzz(func(t *testing.T, data []byte) { _, _ = ParsePkeyTable(data) })
}

func FuzzParseOpenSMConf(f *testing.F) {
	f.Add(readTestdata(f, "opensm-generated-excerpt.conf"))
	f.Fuzz(func(t *testing.T, data []byte) { _, _ = ParseOpenSMConf(data) })
}

func FuzzParseTenants(f *testing.F) {
	f.Add([]byte("tenants:\n  a:\n    - guid: 0x1\n      pkeys: smpquery-pkeys-a.txt\ninfrastructure:\n  - guid: 2\n"))
	f.Fuzz(func(t *testing.T, data []byte) { _, _ = ParseTenants(data) })
}

const limitedDefault = "Default=0x7fff: ALL=limited, SELF=full;\n"

// Cases where OpenSM's parser (osm_prtn_config.c) rejects a file, and so
// gives every port full membership.
func TestParsePartitionsConfRejectsLikeOpenSM(t *testing.T) {
	for name, in := range map[string]string{
		"semicolon first":       "; " + limitedDefault,
		"semicolon on own line": limitedDefault + ";\nA=0x1: 0x10=full;\n",
		"double semicolon":      limitedDefault + "A=1: 0x10;;\n",
		"bad mgid with flags":   limitedDefault + "A=0x1: mgid=notagid,sl=3;\n",
		"unicast mgid, flags":   limitedDefault + "A=0x1: mgid=fe80::1,sl=3;\n",
		"mgid without value":    limitedDefault + "A=0x1: mgid;\n",
		"binary P_Key":          limitedDefault + "A=0b101: 0x10=full;\n",
		"0o GUID":               limitedDefault + "A=0x1: 0o17=full;\n",
		"0b GUID":               limitedDefault + "A=0x1: 0b11=full;\n",
	} {
		if _, err := ParsePartitionsConf([]byte(in)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	// What OpenSM does here depends on what its line buffer still holds, so
	// these read, but never as clean.
	for _, in := range []string{
		"A=0x1: 0x10=full\n;\n",
		"A=0x1: 0x10\n; B=0x2: 0x20=full;\n",
		"A=0x1: mgid=ff12:401b::1;\nB=0x2: 0x20;\n",
	} {
		p, err := ParsePartitionsConf([]byte(limitedDefault + in))
		if err != nil || len(p.Gaps) == 0 {
			t.Errorf("%q: want a gap, got %v", in, err)
		}
	}
	// OpenSM accepts a bad mgid with nothing after it, and drops the group.
	for _, in := range []string{"A=0x1: mgid=notagid;\n", "A=0x1: mgid=224.0.0.1\n"} {
		p, err := ParsePartitionsConf([]byte(limitedDefault + in))
		if err != nil || len(p.Gaps) == 0 {
			t.Errorf("%q: want a gap, got %v", in, err)
		}
	}
}

// OpenSM keeps 31 bytes of a partition name, so a longer one is never found
// again.
func TestLongPartitionNamesAreNotMerged(t *testing.T) {
	const name = "an-extremely-long-partition-name-0001"
	p, err := ParsePartitionsConf([]byte(limitedDefault + name + ": 0x10=full;\n" + name + ": 0x20=full;\n"))
	if err != nil || len(p.List) != 3 {
		t.Fatalf("%d partitions, %v; want Default and two others", len(p.List), err)
	}
}

func TestParseOpenSMConfNeedsAKnownOption(t *testing.T) {
	for _, in := range []string{"Host foo\nUser bar\n", "hello world\n"} {
		if _, err := ParseOpenSMConf([]byte(in)); err == nil {
			t.Errorf("%q: accepted as opensm.conf", in)
		}
	}
}

func TestPartitionConfigFileSetting(t *testing.T) {
	for in, want := range map[string]string{
		"sm_priority 1\n": "",
		"partition_config_file /etc/opensm/partitions.conf\n": "",
		"partition_config_file (null)\n":                      "",
		"partition_config_file /etc/opensm/other.conf\n":      "/etc/opensm/other.conf",
	} {
		s, err := ParseOpenSMConf([]byte(in))
		if err != nil || s.PartitionFile != want {
			t.Errorf("%q: %+v %v", in, s, err)
		}
	}
}

// A file with more partitions than are judged must not read as clean.
func TestManyPartitionsAreAGap(t *testing.T) {
	var b strings.Builder
	b.WriteString(limitedDefault)
	for i := 1; i <= fabricMaxJudged+1; i++ {
		fmt.Fprintf(&b, "%d: ALL;\n", i)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, FabricFilePartitions), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := FabricFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Resources) > fabricMaxJudged {
		t.Errorf("%d resources", len(res.Resources))
	}
	if !strings.Contains(fmt.Sprint(res.Details), "partitions were judged") {
		t.Errorf("no gap: %v", res.Details)
	}
}

// OpenSM names an unnamed partition after its P_Key, four lower case hex
// digits without the member bit, and a later definition finds it by that name.
func TestUnnamedPartitionsAreNamedAfterTheirPKey(t *testing.T) {
	for in, want := range map[string]int{
		"0x0005: 0x10=full;\n0005=0x8000: 0x20=full;\n": 2,
		"0x8005: 0x10=full;\n0005=0x8000: 0x20=full;\n": 2,
		"=0x000a: 0x10=full;\n000a=0: 0x20=full;\n":     2,
		"0x7ff0: 0x10=full;\n7ff0=0x8000: 0x20=full;\n": 2,
		"0x000a: 0x10=full;\n000A=0x8000: 0x20=full;\n": 3, // case matters
		"0x0005: 0x10=full;\n5=0x8000: 0x20=full;\n":    3, // and width
	} {
		p, err := ParsePartitionsConf([]byte(limitedDefault + in))
		if err != nil || len(p.List) != want {
			t.Errorf("%q: %d partitions, %v; want %d", in, len(p.List), err, want)
		}
	}
}

func TestOpenSMPartitionFilePaths(t *testing.T) {
	for in, want := range map[string]struct{ set, other string }{
		"/usr/local/etc/opensm/partitions.conf": {"/usr/local/etc/opensm/partitions.conf", ""},
		"/etc/opensm/partitions.conf":           {"/etc/opensm/partitions.conf", ""},
		"/etc/opensm/tenants-partitions.conf":   {"", "/etc/opensm/tenants-partitions.conf"},
		"partitions.conf":                       {"", "partitions.conf"},
	} {
		s, err := ParseOpenSMConf([]byte("partition_config_file " + in + "\n"))
		if err != nil || s.PartitionFile != want.other || s.DefaultFile != want.set {
			t.Errorf("%q: %+v %v", in, s, err)
		}
	}
}
