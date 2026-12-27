// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A peer is input. A name that is on no list is in none of the text, JSON and
// OCSF output, which hold no control character and suggest no setting to copy.
func TestCorrelateMinerPeerOutput(t *testing.T) {
	const peer = `$(touch /tmp/x)\u001b[31m,203.0.113.1`
	start := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	var telem, flows strings.Builder
	for i := range 90 {
		at := start.Add(time.Duration(i) * time.Minute).Format(time.RFC3339)
		for _, pod := range []string{"a", "b"} {
			rec := func(rest string) {
				fmt.Fprintf(&telem, `{"schemaVersion":"1","time":%q,"node":"n1",%s,"namespace":"t","pod":%q,"podUid":%q}`+"\n", at, rest, pod, pod)
			}
			rec(`"type":"pod","source":"kube","gpuRequest":1`)
			rec(`"type":"gpu_usage","source":"dcgm","gpu":"0","gpuUtilPercent":96`)
			fmt.Fprintf(&flows, `{"schemaVersion":"1","time":%q,"node":"n1","type":"flow","namespace":"t","pod":%q,"peer":"%s","peerPort":443,"peerScope":"external","bytesOut":30000,"bytesIn":900,"durationSeconds":1,"sampling":1}`+"\n", at, pod, peer)
		}
	}
	dir := t.TempDir()
	for name, data := range map[string]string{"t.jsonl": telem.String(), "f.jsonl": flows.String()} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ocsfPath := filepath.Join(dir, "o.json")
	args := []string{"--telemetry", filepath.Join(dir, "t.jsonl"), "--flows", filepath.Join(dir, "f.jsonl")}
	_, text, errOut := correlateCode(t, append(args, "--ocsf", ocsfPath)...)
	_, asJSON, _ := correlateCode(t, append(args, "--format", "json")...)
	ocsf, err := os.ReadFile(ocsfPath)
	if err != nil {
		t.Fatalf("%v %s", err, errOut)
	}
	for name, out := range map[string]string{"text": text, "json": asJSON, "ocsf": string(ocsf)} {
		if !strings.Contains(out, "mostly send") || !strings.Contains(out, "unlisted-name:443") {
			t.Errorf("%s lacks the stand-in for the peer:\n%.3000s", name, out)
		}
		if strings.ContainsAny(out, "\x1b\x1f") || strings.Contains(out, "touch /tmp/x") {
			t.Errorf("%s holds a control character or the name", name)
		}
	}
}
