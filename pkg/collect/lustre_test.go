// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/model"
)

func FuzzLustreFromDir(f *testing.F) {
	for _, name := range []string{"bad", "good"} {
		data, err := os.ReadFile("../../test/fixtures/lustre/" + name + "/get_param.txt")
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data, []byte("adminHosts: [192.0.2.0/24]\n"))
	}
	f.Add([]byte("nodemap.active=0\nmdt.a.nosquash_nids=[*]@tcp *@ 1.2.3.[4-1/0]@o2ib0\n"), []byte(""))
	f.Add([]byte("nodemap..ranges=\n[\nnodemap.x.fileset=\n{\nnodemap.x.offset=\n:\n"), []byte("adminHosts: ['::/48']\n"))
	f.Fuzz(func(t *testing.T, data, admin []byte) {
		dir := t.TempDir()
		for name, b := range map[string][]byte{"mds.txt": data, NFSFileAdminHosts: admin} {
			if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := LustreFromDir(dir); err != nil {
			t.Fatal(err)
		}
	})
}

// A folder with nothing to read is not a clean server.
func TestLustreNothingRead(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{t.TempDir(), dir} {
		res, err := LustreFromDir(d)
		if err != nil || !res.NotCollected[model.KindLustreSettings] || len(res.Resources) != 0 {
			t.Errorf("%+v %v", res, err)
		}
	}
}

// The squash of each FSx file system, as GPW-083 gets it.
func fsxRead(t *testing.T, files ...string) (map[string]model.LustreFSx, *Result) {
	t.Helper()
	dir := t.TempDir()
	for i, data := range files {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%d.json", i)), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res, err := LustreFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]model.LustreFSx{}
	for _, r := range res.Resources {
		if r.Kind() == model.KindLustreFSx {
			out[r.Name()], _ = model.Map(r, "spec")["fileSystem"].(model.LustreFSx)
		}
	}
	return out, res
}

func fsxList(config string) string {
	return `{"FileSystems":[{"FileSystemId":"fs-1","FileSystemType":"LUSTRE","Lifecycle":"AVAILABLE","LustreConfiguration":` + config + `}]}`
}

func TestLustreFSx(t *testing.T) {
	const squashed = `{"RootSquashConfiguration":{"RootSquash":"365534:65534"}}`
	for name, c := range map[string]struct {
		files      []string
		off, whole bool
		exempt     int
	}{
		"not configured":             {[]string{fsxList(`{}`)}, true, true, 0},
		"0:0":                        {[]string{fsxList(`{"RootSquashConfiguration":{"RootSquash":"0:0"}}`)}, true, true, 0},
		"squashed":                   {[]string{fsxList(squashed)}, false, true, 0},
		"exempt":                     {[]string{fsxList(`{"RootSquashConfiguration":{"RootSquash":"1:1","NoSquashNids":["192.0.2.1@tcp"]}}`)}, false, true, 1},
		"off in one of two files":    {[]string{fsxList(squashed), fsxList(`{}`)}, true, true, 0},
		"off in one of two appended": {[]string{fsxList(`{}`) + "\n" + fsxList(squashed)}, true, true, 0},
		"not uid:gid":                {[]string{fsxList(`{"RootSquashConfiguration":{"RootSquash":"x"}}`)}, false, false, 0},
		"NIDs as one string":         {[]string{fsxList(`{"RootSquashConfiguration":{"RootSquash":"1:1","NoSquashNids":"192.0.2.1@tcp 192.0.2.2@tcp"}}`)}, false, true, 2},
		"NIDs as a number":           {[]string{fsxList(`{"RootSquashConfiguration":{"RootSquash":"1:1","NoSquashNids":1}}`)}, false, false, 0},
		"group 0":                    {[]string{fsxList(`{"RootSquashConfiguration":{"RootSquash":"65534:0"}}`)}, false, false, 0},
		"user 0":                     {[]string{fsxList(`{"RootSquashConfiguration":{"RootSquash":"0:65534"}}`)}, true, true, 0},
		"ID over the maximum":        {[]string{fsxList(`{"RootSquashConfiguration":{"RootSquash":"4294967295:4294967295"}}`)}, false, false, 0},
		"cut list":                   {[]string{strings.TrimSuffix(fsxList(squashed), "}") + `,"NextToken":"abc"}`}, false, false, 0},
		"cut file":                   {[]string{fsxList(squashed) + `{"FileSystems":[`}, false, false, 0},
		"updating":                   {[]string{strings.Replace(fsxList(squashed), "AVAILABLE", "UPDATING", 1)}, false, false, 0},
	} {
		got, res := fsxRead(t, c.files...)
		fs, ok := got["fs-1"]
		whole := !res.PartlyRead[model.KindLustreGaps]
		if !ok || fs.SquashOff != c.off || whole != c.whole || len(fs.Exempt) != c.exempt || res.NotCollected[model.KindLustreSettings] {
			t.Errorf("%s: %+v whole=%t %s", name, fs, whole, res.Details[model.KindLustreGaps])
		}
	}
	// What is not this command's output is never a clean file system.
	for name, file := range map[string]string{
		"empty object": `{}`, "not JSON": `{`, "no configuration": `{"FileSystems":[{"FileSystemId":"fs-2","FileSystemType":"LUSTRE","Lifecycle":"AVAILABLE"}]}`,
		"no type": `{"FileSystems":[{"FileSystemId":"fs-1"}]}`, "no id": `{"FileSystems":[{"FileSystemType":"LUSTRE"}]}`,
	} {
		got, res := fsxRead(t, file)
		if len(got) != 0 || len(res.Details) == 0 {
			t.Errorf("%s: %+v %+v", name, got, res)
		}
		// Beside a file system that reads well, it still leaves the scan
		// incomplete.
		if _, res := fsxRead(t, fsxList(`{}`), file); !res.PartlyRead[model.KindLustreGaps] {
			t.Errorf("%s: beside a good one the scan is complete", name)
		}
	}
}

func FuzzLustreFSx(f *testing.F) {
	for _, name := range []string{"aws-bad", "aws-good"} {
		data, err := os.ReadFile("../../test/fixtures/lustre/" + name + "/describe-file-systems.json")
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "a.json"), data, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LustreFromDir(dir); err != nil {
			t.Fatal(err)
		}
	})
}

// Only the last of a repeated key is read, so the file says two things.
func TestLustreFSxContradictoryOrUnknown(t *testing.T) {
	good := fsxList(`{"RootSquashConfiguration":{"RootSquash":"365534:65534"}}`)
	off := `{"FileSystemId":"fs-2","FileSystemType":"LUSTRE","Lifecycle":"AVAILABLE","LustreConfiguration":{}}`
	for name, file := range map[string]string{
		"RootSquash twice":        fsxList(`{"RootSquashConfiguration":{"RootSquash":"0:0","RootSquash":"1:1"}}`),
		"in another case":         fsxList(`{"RootSquashConfiguration":{"RootSquash":"0:0","rootsquash":"1:1"}}`),
		"NoSquashNids twice":      fsxList(`{"RootSquashConfiguration":{"RootSquash":"1:1","NoSquashNids":["192.0.2.1@tcp"],"NoSquashNids":[]}}`),
		"configuration twice":     fsxList(`{"RootSquashConfiguration":{"RootSquash":"0:0"}},"LustreConfiguration":{"RootSquashConfiguration":{"RootSquash":"1:1"}}`),
		"FileSystems twice":       `{"FileSystems":[` + off + `],` + strings.TrimPrefix(good, "{"),
		"type twice":              strings.Replace(good, `"LUSTRE"`, `"LUSTRE","FileSystemType":"ONTAP"`, 1),
		"an unknown type":         strings.Replace(good, "]}", `,{"FileSystemId":"fs-3","FileSystemType":"LUSTRE2"}]}`, 1),
		"a type in another case":  strings.Replace(good, "]}", `,{"FileSystemId":"fs-3","FileSystemType":"lustre"}]}`, 1),
		"a state that is missing": strings.Replace(good, `"Lifecycle":"AVAILABLE",`, "", 1),
	} {
		if _, res := fsxRead(t, file); !res.PartlyRead[model.KindLustreGaps] && !res.NotCollected[model.KindLustreSettings] {
			t.Errorf("%s: the scan is complete", name)
		}
	}
}

// An AWS list without a Lustre file system is said, also beside the output of
// lctl, and a byte order mark does not make it one of lctl.
func TestLustreFSxNoneBesideLctl(t *testing.T) {
	lctl, err := os.ReadFile("../../test/fixtures/lustre/good/get_param.txt")
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		file, data      string
		lctl, none, gap bool
	}{
		"beside lctl":            {"aws.json", `{"FileSystems":[]}`, true, true, false},
		"cut beside lctl":        {"aws.json", `{"FileSystems":[`, true, false, true},
		"lustre beside lctl":     {"aws.json", fsxList(`{}`), true, false, false},
		"byte order mark, alone": {"aws.txt", "\xef\xbb\xbf" + `{"FileSystems":[]}`, false, false, false},
	} {
		dir := t.TempDir()
		files := map[string][]byte{c.file: []byte(c.data)}
		if c.lctl {
			files["get_param.txt"] = lctl
		}
		for file, data := range files {
			if err := os.WriteFile(filepath.Join(dir, file), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		res, err := LustreFromDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		none := false
		for _, r := range res.Resources {
			none = none || r.Kind() == model.KindLustreFSxNone
		}
		details := res.Details[model.KindLustreGaps] + res.Details[model.KindLustreSettings]
		if !c.lctl {
			// It gets the wording of AWS, not that of lctl.
			if !strings.Contains(details, "aws fsx describe-file-systems") || strings.Contains(details, "nodemap") {
				t.Errorf("%s: %q", name, details)
			}
		} else if none != c.none || (details != "") != c.gap {
			t.Errorf("%s: none=%t %q", name, none, details)
		}
	}
}
