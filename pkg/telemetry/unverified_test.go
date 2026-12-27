// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// Without node access a GPU name is taken on trust, so a pod can claim a
// request it does not have. That must not hide that its processes were not
// read, whether they were refused or did not fit in the budget.
func TestUnreadPodWithUnverifiedRequestIsSaid(t *testing.T) {
	const uid = "11111111-1111-4111-8111-111111111111"
	pods := filepath.Join(t.TempDir(), "pods.json")
	list := `{"items":[{"metadata":{"uid":"` + uid + `","name":"web","namespace":"team-a"},"spec":{"containers":[{"resources":{"limits":{"nvidia.com/gpu.made-up":"1"}}}]},"status":{"phase":"Running","containerStatuses":[{"state":{"running":{}}}]}}]}`
	if err := os.WriteFile(pods, []byte(list), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, scan := range map[string]ScanOptions{
		"refused": {OpenDir: denied(openDir, 1, fs.ErrPermission, "200")},
		"no time": {FilesBudget: -1},
	} {
		root := fakeProc(t, map[int][]string{200: {"/dev/null"}}, map[int]string{200: "0::/kubepods/besteffort/pod" + uid + "/x\n"})
		a := NewAgent(Config{Node: "n", HostPID: true, ProcRoot: root, Pods: FilePods(pods)})
		a.scan = scan
		recs, err := a.Collect(context.Background())
		if err != nil || recs[0].GPURequest == nil || *recs[0].GPURequest != 1 {
			t.Fatalf("%s: the request was not taken on trust: %+v, %v", name, recs, err)
		}
		g := ProcGaps(recs)
		st := states(recs)
		if len(st) != 2 || st[1].Pod != "web" || st[1].State != StateError || g.Rounds != 1 || len(g.Pods) != 1 {
			t.Errorf("%s: states %+v, gaps %+v", name, st, g)
		}
	}
}
