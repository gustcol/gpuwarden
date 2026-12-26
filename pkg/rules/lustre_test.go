// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

func lustreScan(t *testing.T, dir string) rules.Outcome {
	t.Helper()
	res, err := collect.LustreFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := rules.DefaultLustre()
	if err != nil {
		t.Fatal(err)
	}
	out, err := rules.Run(context.Background(), rs, res.Resources, rules.Options{Platform: rules.PlatformLustre,
		NotCollected: res.NotCollected, PartlyRead: res.PartlyRead, Details: res.Details})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// lustreRun scans files, each one saved output. A file named admin is the list
// of administration hosts.
func lustreRun(t *testing.T, admin string, files ...string) rules.Outcome {
	t.Helper()
	dir := t.TempDir()
	write := func(name, text string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for i, f := range files {
		write("mds"+string(rune('0'+i))+".txt", f)
	}
	if admin != "" {
		write(collect.NFSFileAdminHosts, admin)
	}
	return lustreScan(t, dir)
}

func lustreLines(lines ...string) string { return strings.Join(lines, "\n") + "\n" }

func mdt(squash, exempt string) string {
	return lustreLines("mdt.data-MDT0000.root_squash="+squash, "mdt.data-MDT0000.nosquash_nids="+exempt)
}

// nodemap is the output for one nodemap. Properties given replace those of a
// closed one; "-" leaves the property out.
func nodemap(name string, props ...string) string {
	all := [][2]string{{"admin_nodemap", "0"}, {"deny_mount", "0"}, {"enable_cap_mask", "off"}, {"fileset", "[]"}, {"idmap", "[]"}, {"map_mode", "all"}, {"offset", "-"},
		{"squash_gid", "65534"}, {"ranges", "\n[\n { id: 1, start_nid: 192.0.2.2@tcp, end_nid: 192.0.2.3@tcp }\n]"}, {"squash_uid", "65534"}, {"trusted_nodemap", "0"}}
	if name == "default" {
		all = slices.DeleteFunc(all, func(p [2]string) bool { return p[0] == "ranges" || p[0] == "idmap" })
	}
	var b strings.Builder
	for _, p := range all {
		for _, over := range props {
			if k, v, _ := strings.Cut(over, "="); k == p[0] {
				p[1] = v
			}
		}
		if p[1] != "-" {
			b.WriteString("nodemap." + name + "." + p[0] + "=" + p[1] + "\n")
		}
	}
	return b.String()
}

func nodemapsOn(maps ...string) string { return "nodemap.active=1\n" + strings.Join(maps, "") }

const nodemapsOff = "nodemap.active=0\n"

// lustreFound lists the findings as "rule object".
func lustreFound(out rules.Outcome) []string {
	var got []string
	for _, f := range out.Findings {
		got = append(got, f.RuleID+" "+f.Name)
	}
	slices.Sort(got)
	return got
}

func TestLustreRules(t *testing.T) {
	closed, squash := nodemap("default"), mdt("65534:65534", "NONE")
	off := mdt("0:0", "NONE")
	both := []string{"GPW-083 ten", "GPW-084 ten"}
	root, ids := both[:1], both[1:]
	ten := func(mdts string, props ...string) []string {
		return []string{nodemapsOn(closed, nodemap("ten", props...)) + mdts}
	}
	idmap := func(client, fs string) string {
		return "idmap=\n[\n { idtype: uid, client_id: " + client + ", fs_id: " + fs + " },\n { idtype: gid, client_id: " + client + ", fs_id: " + fs + " }\n]"
	}
	uidOnly := func(fs string) string { return "idmap=\n[\n { idtype: uid, client_id: 0, fs_id: " + fs + " }\n]" }
	ind := func(s string) string {
		return " " + strings.ReplaceAll(strings.TrimSuffix(s, "\n"), "\n", "\n ") + "\n"
	}
	open := []string{"admin_nodemap=1", "trusted_nodemap=1"}
	// Two patterns that are the same for more than the 80 characters shown.
	list := "192.0.2.[100,101,102,103,104,105,106,107,108,109,110,111,112,113,114,115,116,117,118,119,"
	harmless, reaches := list+"4]@tcp", list+"3]@tcp"
	defaultAdmin := nodemapsOn(nodemap("default", "admin_nodemap=1"))
	for name, c := range map[string]struct {
		admin      string
		files      []string
		want       []string
		incomplete bool
	}{
		// A network in a NID is not a number and a step.
		"cidr exempt":            {files: ten(mdt("65534:65534", "192.0.2.0/24@tcp"), "admin_nodemap=1"), want: root},
		"cidr, one admin host":   {admin: "adminHosts: [192.0.2.0]\n", files: []string{nodemapsOff + closed + mdt("65534:65534", "192.0.2.0/24@tcp")}, want: []string{"GPW-083 lustre", "GPW-084 lustre"}},
		"cidr of admin hosts":    {admin: "adminHosts: [192.0.2.0/24]\n", files: []string{nodemapsOff + closed + mdt("65534:65534", "192.0.2.0/25@tcp")}, want: []string{"GPW-084 lustre"}},
		"cidr outside the range": {files: ten(mdt("65534:65534", "192.0.2.0/31@tcp"), "admin_nodemap=1")},
		"step outside brackets":  {files: ten(mdt("65534:65534", "192.0.2.[1-4]/1@tcp"), "admin_nodemap=1"), incomplete: true},
		// ID 0 goes through the idmap whatever trusted and map_mode say.
		"trusted idmap":          {files: ten(off, "trusted_nodemap=1", idmap("0", "1001")), want: both},
		"trusted idmap squashed": {files: ten(squash, "trusted_nodemap=1", idmap("0", "1001")), want: both},
		"gid_only idmap":         {files: ten(off, "map_mode=gid_only", idmap("0", "1001")), want: both},
		"projid idmap":           {files: ten(off, "map_mode=projid", idmap("0", "0")), want: both},
		"uid 0 alone to a user":  {files: ten(off, uidOnly("1001"))},
		"uid 0 alone to 0":       {files: ten(off, uidOnly("0"))},
		// Each file is complete by itself.
		"second file without active":  {files: []string{nodemapsOn(closed) + squash, strings.ReplaceAll(off, "MDT0000", "MDT0001")}, want: nil, incomplete: true},
		"second file only active":     {files: []string{nodemapsOn(closed) + squash, "nodemap.active=1\n"}, incomplete: true},
		"second file without default": {files: []string{nodemapsOn(closed) + squash, "nodemap.active=1\n" + squash}, incomplete: true},
		"ranges in one file only":     {files: []string{ten(off, append(open, "ranges=-")...)[0], ten(off, append(open, "ranges=[]")...)[0]}, incomplete: true},
		"deny_mount in one file only": {files: []string{ten(off, append(open, "deny_mount=-")...)[0], ten(off, append(open, "deny_mount=1")...)[0]}, want: both},
		"fileset in one file only":    {files: []string{ten(off, append(open, "fileset=-")...)[0], ten(off, append(open, "fileset=/t")...)[0]}, incomplete: true},
		// Indented parameters and blocks that do not belong are reported.
		"indented nodemap":       {files: []string{nodemapsOn(closed) + squash + ind(nodemap("ten", open...))}, want: ids, incomplete: true},
		"indented target":        {files: []string{defaultAdmin + squash + " mdt.data-MDT0001.root_squash=0:0\n"}, want: []string{"GPW-083 default"}, incomplete: true},
		"a value with a block":   {files: []string{nodemapsOn(closed) + " 1\n" + squash}, incomplete: true},
		"unclosed exports":       {files: []string{nodemapsOn(closed) + squash + "nodemap.default.exports=\n[\n { nid: 0@lo }\n" + nodemap("ten", open...)}, want: ids, incomplete: true},
		"unclosed, then target":  {files: []string{defaultAdmin + squash + "nodemap.default.exports=\n[\n { nid: 0@lo }\n" + strings.ReplaceAll(off, "MDT0000", "MDT0001")}, want: []string{"GPW-083 default"}, incomplete: true},
		"exports without a list": {files: []string{nodemapsOn(closed+"nodemap.default.exports=\n") + squash}, incomplete: true},
		// Patterns are told apart in full.
		"long patterns":          {files: ten(mdt("65534:65534", harmless+" "+reaches), "admin_nodemap=1"), want: root},
		"offset when closed":     {files: ten(squash, "offset=\n{\n start_uid: 100000,\n limit_uid: 65536\n}"), incomplete: true},
		"comma before lo":        {files: []string{nodemapsOff + mdt("65534:65534", "192.0.2.9@tcp,0@lo")}, want: []string{"GPW-084 lustre"}, incomplete: true},
		"an address on lo":       {files: []string{nodemapsOff + mdt("65534:65534", "192.0.2.9@lo")}, want: []string{"GPW-084 lustre"}, incomplete: true},
		"comma, then parent":     {files: ten(off, append(open, "fileset=/a,/../..")...), want: both},
		"comma, parent, list":    {files: ten(off, append(open, "fileset=\n[\n { primary: /a,/../.. }\n]")...), want: both},
		"comma in a folder":      {files: ten(off, append(open, "fileset=\n[\n { primary:     /a,b }\n]")...)},
		"read only fileset":      {files: ten(off, append(open, "fileset=\n[\n { primary:     /a, mode: ro }\n]")...)},
		"after a comma unknown":  {files: ten(off, append(open, "fileset=\n[\n { primary: / ,ro }\n]")...), incomplete: true},
		"offset, fileset":        {files: ten(off, "admin_nodemap=1", "trusted_nodemap=1", "fileset=/t", "offset=\n{\n start_uid: 100000,\n limit_uid: 65536\n}")},
		"offset, not mounted":    {files: ten(off, "deny_mount=1", "offset=\n{\n start_uid: 100000,\n limit_uid: 65536\n}")},
		"offset in one line":     {files: ten(off, "admin_nodemap=1", "offset=1"), want: root, incomplete: true},
		"cap mask":               {files: ten(squash, "enable_cap_mask=\ntype: mask\ncaps: cap_dac_read_search")},
		"cap set nothing":        {files: ten(squash, "enable_cap_mask=\ntype: set\ncaps: 0")},
		"cap set":                {files: ten(squash, "enable_cap_mask=\ntype: set\ncaps: cap_dac_read_search"), incomplete: true},
		"cap set, fileset":       {files: ten(squash, "fileset=/t", "enable_cap_mask=\ntype: set\ncaps: cap_dac_read_search")},
		"cap form unknown":       {files: ten(squash, "enable_cap_mask=set:cap_chown"), incomplete: true},
		"default install":        {files: []string{nodemapsOff + closed + off}, want: []string{"GPW-083 lustre", "GPW-084 lustre"}},
		"squash on":              {files: []string{nodemapsOff + squash}, want: []string{"GPW-084 lustre"}},
		"exempt client":          {files: []string{nodemapsOff + mdt("65534:65534", "192.0.2.[2-9]@tcp 0@lo")}, want: []string{"GPW-083 lustre", "GPW-084 lustre"}},
		"server itself":          {files: []string{nodemapsOff + mdt("65534:65534", "0@lo *@lo")}, want: []string{"GPW-084 lustre"}},
		"exempt admin hosts":     {admin: "adminHosts: [192.0.2.0/29]\n", files: []string{nodemapsOff + mdt("65534:65534", "192.0.2.[2-6/2]@tcp")}, want: []string{"GPW-084 lustre"}},
		"one exempt not admin":   {admin: "adminHosts: [192.0.2.2]\n", files: []string{nodemapsOff + mdt("65534:65534", "192.0.2.[2-3]@tcp")}, want: []string{"GPW-083 lustre", "GPW-084 lustre"}},
		"closed":                 {files: []string{nodemapsOn(closed) + off}},
		"default trusted":        {files: []string{nodemapsOn(nodemap("default", "trusted_nodemap=1")) + squash}, want: []string{"GPW-084 default"}},
		"default admin":          {files: []string{nodemapsOn(nodemap("default", "admin_nodemap=1")) + off}, want: []string{"GPW-083 default"}},
		"default admin squashed": {files: []string{nodemapsOn(nodemap("default", "admin_nodemap=1")) + squash}},
		"default fileset":        {files: []string{nodemapsOn(nodemap("default", "admin_nodemap=1", "trusted_nodemap=1", "fileset=/tenant-a")) + off}},
		"named open":             {files: ten(off, "admin_nodemap=1", "trusted_nodemap=1"), want: both},
		"old fileset":            {files: ten(off, "admin_nodemap=1", "trusted_nodemap=1", "fileset=/tenant-a")},
		"old empty fileset":      {files: ten(off, "trusted_nodemap=1", "fileset="), want: ids},
		"new fileset":            {files: ten(off, "admin_nodemap=1", "trusted_nodemap=1", "fileset=\n[\n { primary:     /tenant-a },\n { alternate:   /tenant-b }\n]")},
		"fileset root":           {files: ten(off, "trusted_nodemap=1", "fileset=\n[\n { primary:     / }\n]"), want: ids},
		"alternate root":         {files: ten(off, "trusted_nodemap=1", "fileset=\n[\n { primary: /a },\n { alternate: /b/.. }\n]"), want: ids},
		"fileset unknown":        {files: ten(off, "trusted_nodemap=1", "fileset=\n[\n something\n]"), incomplete: true},
		"fileset cut off":        {files: ten(off, "trusted_nodemap=1", "fileset=\n[\n { primary: /a },"), incomplete: true},
		"fileset missing":        {files: ten(off, "trusted_nodemap=1", "fileset=-"), incomplete: true},
		"no ranges":              {files: ten(off, "admin_nodemap=1", "trusted_nodemap=1", "ranges=[]")},
		"ranges missing":         {files: ten(off, "trusted_nodemap=1", "ranges=-"), incomplete: true},
		"range in another form":  {files: ten(off, "trusted_nodemap=1", "ranges=\n[\n { something }\n]"), want: ids},
		"deny mount":             {files: ten(off, "admin_nodemap=1", "trusted_nodemap=1", "deny_mount=1")},
		"admin nodemap":          {admin: "adminHosts: [192.0.2.0/24]\n", files: ten(off, "admin_nodemap=1", "trusted_nodemap=1")},
		"half an admin nodemap":  {admin: "adminHosts: [192.0.2.2]\n", files: ten(off, "admin_nodemap=1", "trusted_nodemap=1"), want: both},
		"idmap of one user":      {files: ten(off, idmap("1001", "1001"))},
		"idmap root to root":     {files: ten(off, idmap("0", "0")), want: root},
		"same, squash on":        {files: ten(squash, idmap("0", "0"))},
		"idmap root to a user":   {files: ten(squash, idmap("0", "1001")), want: root},
		"idmap root to nobody":   {files: ten(off, idmap("0", "65534"))},
		"idmap missing":          {files: ten(off, "idmap=-"), incomplete: true},
		"idmap not understood":   {files: ten(off, "idmap=\n[\n other\n]"), incomplete: true},
		"squash_uid 0":           {files: ten(off, "squash_uid=0"), incomplete: true},
		"gids only":              {files: ten(off, "map_mode=gid_only"), want: ids},
		"uids only":              {files: ten(off, "map_mode=uid_only"), want: ids},
		"both":                   {files: ten(off, "map_mode=both")},
		"map_mode unknown":       {files: ten(off, "map_mode=other"), incomplete: true},
		"map_mode missing":       {files: ten(off, "map_mode=-"), incomplete: true},
		"admin missing":          {files: ten(off, "admin_nodemap=-"), incomplete: true},
		"trusted missing":        {files: ten(off, "trusted_nodemap=-"), incomplete: true},
		"offset":                 {files: ten(off, "trusted_nodemap=1", "offset=\n{\n start_uid: 100000,\n limit_uid: 65536\n}"), incomplete: true},
		"admin and exempt":       {files: ten(mdt("65534:65534", "192.0.2.[3-4]@tcp"), "admin_nodemap=1"), want: root},
		"admin, exempt outside":  {files: ten(mdt("65534:65534", "192.0.2.[4-9]@tcp *@o2ib"), "admin_nodemap=1")},
		"no default nodemap":     {files: []string{nodemapsOn(nodemap("ten")) + off}, incomplete: true},
		"no nodemap.active":      {files: []string{off}, incomplete: true},
		"no root_squash":         {files: []string{nodemapsOff + "mdt.data-MDT0000.nosquash_nids=NONE\n"}, want: []string{"GPW-084 lustre"}, incomplete: true},
		"no target":              {files: []string{nodemapsOff}, want: []string{"GPW-084 lustre"}, incomplete: true},
		"no nosquash_nids":       {files: []string{nodemapsOff + "mdt.data-MDT0000.root_squash=65534:65534\n"}, want: []string{"GPW-084 lustre"}, incomplete: true},
		"exempt not understood":  {files: []string{nodemapsOff + mdt("65534:65534", "somebody")}, want: []string{"GPW-084 lustre"}, incomplete: true},
		"error in the output":    {files: []string{nodemapsOn(closed) + off + "error: get_param: param_path 'x': No such file\n"}, incomplete: true},
		"cut off":                {files: []string{nodemapsOn(closed) + strings.TrimSuffix(off, "\n")}, incomplete: true},
		"files disagree":         {files: []string{nodemapsOn(closed) + squash, nodemapsOn(nodemap("default", "trusted_nodemap=1")) + squash}, want: []string{"GPW-084 default"}, incomplete: true},
		"files disagree on off":  {files: []string{nodemapsOn(closed) + squash, nodemapsOff + squash}, want: []string{"GPW-084 lustre"}, incomplete: true},
		"a line in the exports":  {files: []string{nodemapsOn(closed+"nodemap.default.exports=\n[\n { nid: 192.0.2.2@tcp, uuid: x\nnodemap.active=0\n }\n]\n") + off}, want: []string{"GPW-083 lustre", "GPW-084 lustre"}, incomplete: true},
	} {
		out := lustreRun(t, c.admin, c.files...)
		if got := lustreFound(out); !slices.Equal(got, c.want) {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
		if got := rules.Incomplete(out.Skips); got != c.incomplete {
			t.Errorf("%s: incomplete %v, want %v: %+v", name, got, c.incomplete, out.Skips)
		}
	}
}

// The worst target counts, and the message names it.
func TestLustreWorstTarget(t *testing.T) {
	out := lustreRun(t, "", nodemapsOff+mdt("65534:65534", "NONE")+"mdt.data-MDT0001.root_squash=0:0\nmdt.data-MDT0001.nosquash_nids=NONE\n")
	if len(out.Findings) != 2 || !strings.Contains(out.Findings[0].Message+out.Findings[1].Message, "off on data-MDT0001 and") {
		t.Errorf("%+v", out.Findings)
	}
}

// An accepted finding does not cover a client or a range added later, and
// keeps its key when something it does not speak about changes.
func TestLustreKeys(t *testing.T) {
	keys := func(files ...string) []string {
		var out []string
		for _, f := range lustreRun(t, "", files...).Findings {
			out = append(out, f.RuleID+" "+f.Name+" "+f.Key)
		}
		slices.Sort(out)
		return out
	}
	one, two := nodemapsOff+mdt("65534:65534", "192.0.2.1@tcp"), nodemapsOff+mdt("65534:65534", "192.0.2.1@tcp 192.0.2.2@tcp")
	if a, b := keys(one), keys(two); slices.Equal(a, b) {
		t.Errorf("a new exempt client keeps the key %q", a)
	}
	open := func(ranges string) string {
		return nodemapsOn(nodemap("default"), nodemap("ten", "trusted_nodemap=1", "ranges="+ranges)) + mdt("0:0", "NONE")
	}
	a := "\n[\n { id: 1, start_nid: 192.0.2.2@tcp, end_nid: 192.0.2.3@tcp }\n]"
	b := "\n[\n { id: 7, start_nid: 192.0.2.2@tcp, end_nid: 192.0.2.3@tcp }\n]"
	more := "\n[\n { id: 1, start_nid: 192.0.2.2@tcp, end_nid: 192.0.2.3@tcp }\n { id: 2, start_nid: 192.0.2.9@tcp, end_nid: 192.0.2.9@tcp }\n]"
	if x, y := keys(open(a)), keys(open(b)); !slices.Equal(x, y) {
		t.Errorf("the range id changes the key: %q %q", x, y)
	}
	if x, y := keys(open(a)), keys(open(more)); slices.Equal(x, y) {
		t.Errorf("a new range keeps the key %q", x)
	}
}

func TestLustreFixtures(t *testing.T) {
	bad := lustreScan(t, "../../test/fixtures/lustre/bad")
	if got, want := lustreFound(bad), []string{"GPW-083 ten_a", "GPW-084 ten_a"}; !slices.Equal(got, want) {
		t.Errorf("bad fixture: %q", got)
	}
	good := lustreScan(t, "../../test/fixtures/lustre/good")
	if len(good.Findings) != 0 || rules.Incomplete(good.Skips) {
		t.Errorf("good fixture: %+v %+v", good.Findings, good.Skips)
	}
}

// A name, a pattern and a range are told apart in full, not by what is shown.
func TestLustreFullKeys(t *testing.T) {
	keys := func(file string) []string {
		var out []string
		for _, f := range lustreRun(t, "", file).Findings {
			out = append(out, f.RuleID+" "+f.Name+" "+f.Key)
		}
		slices.Sort(out)
		return out
	}
	list := "192.0.2.[100,101,102,103,104,105,106,107,108,109,110,111,112,113,114,115,116,117,118,119,"
	odd := func(end string) string {
		return nodemapsOn(nodemap("default"), nodemap("ten", "trusted_nodemap=1", "ranges=\n[\n { "+strings.Repeat("z", 90)+end+" }\n]")) + mdt("0:0", "NONE")
	}
	long := func(end string) string {
		return nodemapsOn(nodemap("default"), nodemap(strings.Repeat("n", 90)+end, "trusted_nodemap=1")) + mdt("0:0", "NONE")
	}
	for name, c := range map[string][2]string{
		"pattern": {nodemapsOff + mdt("65534:65534", list+"200]@tcp"), nodemapsOff + mdt("65534:65534", list+"200,201]@tcp")},
		"range":   {odd("a"), odd("b")},
		"nodemap": {long("a"), long("b")},
	} {
		if a, b := keys(c[0]), keys(c[1]); len(a) == 0 || slices.Equal(a, b) {
			t.Errorf("%s: %q and %q", name, a, b)
		}
	}
}

// Input that multiplies patterns by ranges ends soon, and is not clean.
func TestLustreHostileInput(t *testing.T) {
	var b strings.Builder
	b.WriteString("nodemap.active=1\n" + nodemap("default"))
	address := func(i int) string { return fmt.Sprintf("10.%d.%d.%d@tcp", i>>16&255, i>>8&255, i&255) }
	for n := 0; b.Len() < 3<<20; n++ {
		ranges := "\n[\n"
		for i := range 2000 {
			ranges += fmt.Sprintf(" { id: 1, start_nid: %[1]s, end_nid: %[1]s }\n", address(n*2000+i))
		}
		b.WriteString(nodemap(fmt.Sprintf("n%d", n), "admin_nodemap=1", "ranges="+ranges+"]"))
	}
	b.WriteString("mdt.a.root_squash=1:1\n")
	for n := 0; b.Len() < 4<<20; n++ {
		b.WriteString("mdt.a.nosquash_nids=")
		for i := range 4000 {
			fmt.Fprintf(&b, "11.%d.%d.%d@tcp ", n&255, i>>8, i&255)
		}
		b.WriteString("\n")
	}
	start := time.Now()
	out := lustreRun(t, "adminHosts: [10.0.0.0/16]\n", b.String())
	// The limit leaves room for the race detector.
	if took := time.Since(start); took > 20*time.Second {
		t.Errorf("took %s", took)
	}
	if !rules.Incomplete(out.Skips) {
		t.Error("not marked incomplete")
	}
}

// A line inside a list may come from a client, such as its uuid. What is read
// after a list was left unclosed never takes a finding away.
func TestLustreAfterUnclosedList(t *testing.T) {
	open := []string{"admin_nodemap=1", "trusted_nodemap=1"}
	without := func(prop string) string {
		return nodemap("default") + nodemap("ten", append(slices.Clone(open), prop+"=-")...)
	}
	rooted := mdt("0:0", "NONE")
	one := func(key string) string { return "nodemap.ten." + key }
	offsetBlock := "offset=\n{\n start_uid: 100000,\n limit_uid: 65536\n}"
	cases := map[string]struct{ base, line string }{
		"offset":           {without("offset") + rooted, one("offset=1")},
		"offset block":     {without("offset") + rooted, one(offsetBlock)},
		"deny_mount":       {without("deny_mount") + rooted, one("deny_mount=1")},
		"fileset":          {without("fileset") + rooted, one("fileset=/t")},
		"fileset list":     {without("fileset") + rooted, one("fileset=\n[\n { primary: /t }\n]")},
		"no ranges":        {without("ranges") + rooted, one("ranges=[]")},
		"admin=0":          {without("admin_nodemap") + rooted, one("admin_nodemap=0")},
		"trusted=0":        {without("trusted_nodemap") + rooted, one("trusted_nodemap=0")},
		"map_mode":         {without("map_mode") + rooted, one("map_mode=all")},
		"squash on":        {nodemap("default") + nodemap("ten", open...) + "mdt.data-MDT0000.nosquash_nids=NONE\n", "mdt.data-MDT0000.root_squash=1:1"},
		"nodemaps off":     {nodemap("default") + nodemap("ten", open...) + rooted, "nodemap.active=0"},
		"squash_uid":       {nodemap("default") + nodemap("ten", "squash_uid=-", "idmap=\n[\n { idtype: uid, client_id: 0, fs_id: 1001 },\n { idtype: gid, client_id: 0, fs_id: 1001 }\n]") + rooted, one("squash_uid=1001")},
		"ranges of admins": {without("ranges") + rooted, one("ranges=\n[\n { id: 1, start_nid: 192.0.2.9@tcp, end_nid: 192.0.2.9@tcp }\n]")},
	}
	all := func(out rules.Outcome) []string {
		var got []string
		for _, f := range out.Findings {
			got = append(got, f.RuleID+" "+f.Name)
		}
		return got
	}
	const list = "nodemap.default.exports=\n[\n { nid: 192.0.2.2@tcp, uuid: x\n"
	for name, c := range cases {
		before := all(lustreRun(t, "adminHosts: [192.0.2.9]\n", "nodemap.active=1\n"+c.base))
		for place, text := range map[string]string{
			"in the list": list + c.line + "\n, dev: data }\n]\n",
			"at the end":  list + c.line + "\n",
			// The list is closed first, so only the rest of its line is left.
			"after a ]": list + "]\n" + c.line + "\n, dev: data }\n]\n",
			"indented":  list + " " + strings.ReplaceAll(c.line, "\n", "\n ") + "\n]\n",
		} {
			out := lustreRun(t, "adminHosts: [192.0.2.9]\n", "nodemap.active=1\n"+text+c.base)
			got := all(out)
			for _, want := range before {
				if !slices.Contains(got, want) {
					t.Errorf("%s, %s: %s is gone, left %v", name, place, want, got)
				}
			}
			if !rules.Incomplete(out.Skips) {
				t.Errorf("%s, %s: not marked incomplete", name, place)
			}
		}
	}
}

// A declared pattern does not hide another that is the same for as far as it is
// shown.
func TestLustreLongAdminPattern(t *testing.T) {
	list := "192.0.2.[100,101,102,103,104,105,106,107,108,109,110,111,112,113,114,115,116,117,118,119,"
	admin := "adminHosts: [192.0.2.1"
	for i := 100; i < 120; i++ {
		admin += fmt.Sprintf(", 192.0.2.%d", i)
	}
	out := lustreRun(t, admin+"]\n", nodemapsOff+mdt("65534:65534", list+"1]@tcp "+list+"3]@tcp"))
	if got := lustreFound(out); !slices.Contains(got, "GPW-083 lustre") {
		t.Errorf("findings %v", got)
	}
}

// Networks that are walked address by address against many hosts end soon.
func TestLustreManyAdminHosts(t *testing.T) {
	var admin strings.Builder
	admin.WriteString("adminHosts:\n")
	for i := range 20000 {
		fmt.Fprintf(&admin, "- 2001:db8::%x\n", i)
	}
	var file strings.Builder
	file.WriteString(nodemapsOff + "mdt.a.root_squash=1:1\nmdt.a.nosquash_nids=")
	for i := range 4000 {
		fmt.Fprintf(&file, "2001:db8::/%d@tcp%d ", 110, i)
	}
	file.WriteString("\n")
	start := time.Now()
	out := lustreRun(t, admin.String(), file.String())
	// The limit leaves room for the race detector.
	if took := time.Since(start); took > 15*time.Second {
		t.Errorf("took %s", took)
	}
	if got := lustreFound(out); !slices.Contains(got, "GPW-083 lustre") {
		t.Errorf("findings %v", got)
	}
}
