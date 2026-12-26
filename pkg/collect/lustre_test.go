// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"os"
	"path/filepath"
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
