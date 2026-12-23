// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package attest_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/internal/attest"
)

func TestNonceFiles(t *testing.T) {
	dir := t.TempDir()
	path, data := filepath.Join(dir, "nonce.json"), filepath.Join(dir, "request.bin")
	n, err := attest.NewNonce(path, data, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	block, err := os.ReadFile(data)
	if err != nil || len(block) != 64 || !bytes.Equal(block[:32], n.Value[:]) || !bytes.Equal(block[32:], make([]byte, 32)) {
		t.Fatalf("request file: %x %v", block, err)
	}
	read, err := attest.LoadNonce(path)
	if err != nil || read != (attest.Nonce{Value: n.Value, Issued: read.Issued}) || !read.Issued.Equal(n.Issued) {
		t.Fatalf("%v %v", read, err)
	}
	before, _ := os.ReadFile(path)
	if _, err := attest.NewNonce(path, "", time.Now()); err == nil {
		t.Error("an existing nonce file was replaced")
	}
	other := filepath.Join(dir, "other.json")
	if _, err := attest.NewNonce(other, data, time.Now()); err == nil {
		t.Error("an existing request file was replaced")
	}
	if _, err := os.Stat(other); !os.IsNotExist(err) {
		t.Error("the nonce file of a failed run was left behind")
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Error("the nonce file changed")
	}
	second, err := attest.NewNonce(other, "", time.Now())
	if err != nil || second.Value == n.Value {
		t.Errorf("the nonce repeats: %v", err)
	}
}

func TestPolicyRefusesWhatItDoesNotKnow(t *testing.T) {
	for _, body := range []string{
		``, `{}`, `{"version":2}`, `{"version":1,"snpp":{}}`, `{"version":1,"SNP":{}}`, `{"version":1,"snp":null}`,
		`{"version":1,"snp":{"minTCB":{"snp":1}}}`, `{"version":1,"snp":{"minTcb":{}}}`, `{"version":1,"snp":{"minTcb":{"snp":256}}}`,
		`{"version":1,"snp":{"minTcb":{"snp":-1}}}`, `{"version":1,"snp":{"allowVlek":true,"allowVlek":false}}`,
		`{"version":1,"snp":{"measurements":[]}}`, `{"version":1,"snp":{"measurements":["ab"]}}`,
		`{"version":1,"snp":{"minFirmware":"1.55"}}`, `{"version":1,"snp":{"product":"milan"}}`, `{"version":1,"snp":{"vmpl":4}}`,
		`{"version":1,"snp":{"requirePlatform":["magic"]}}`, `{"version":1,"maxAge":"-1h"}`, `{"version":1,"maxAge":"soon"}`,
		`{"version":1,"nvidia":{"gpus":-1}}`, `{"version":1,"nvidia":{"minDriverVersion":"new"}}`, `{"version":1} {}`,
		`{"version":1,"nvidia":{"hwModels":[]}}`, `{"version":1,"nvidia":{"gpus":0}}`,
		`{"version":1,"nvidia":{"minDriverVersion":""}}`, `{"version":1,"snp":{"product":""}}`, `{"version":1,"snp":{"requirePlatform":[]}}`,
		`{"version":1,"snp":{"cspIds":["x"]}}`, strings.Repeat(" ", 70<<10),
	} {
		path := filepath.Join(t.TempDir(), "policy.json")
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := attest.LoadPolicy(path); err == nil {
			t.Errorf("accepted %.80q", body)
		}
	}
}
