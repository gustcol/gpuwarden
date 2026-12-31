// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package follow_test

import (
	"fmt"
	"testing"
	"time"
)

// Flow and contact records are for a batch run. In a telemetry file they are
// read past, as by a batch run: they change no finding and name no node.
func TestFlowRecordsAreReadPast(t *testing.T) {
	f := resumed(t, options())
	ts := at(0).Format(time.RFC3339)
	flows := fmt.Sprintf(`{"schemaVersion":"1","type":"contact","time":"%s","node":"n9","namespace":"team-b","pod":"web","peer":"192.0.2.1","peerScope":"external"}`+"\n"+
		`{"schemaVersion":"1","type":"flow","time":"%s","node":"n9","namespace":"team-b","pod":"web","peer":"192.0.2.1","peerScope":"external","bytesOut":1,"bytesIn":1}`+"\n", ts, ts)
	f.Feed(0, []byte(flows+round(0, "n1", "web")), at(0))
	res := f.Tick(at(0))
	res, _ = run(f, 1, 20, "n1", "web")
	if len(res.Gaps) != 0 || len(res.Open) != 1 || len(res.Dataset.Flows) != 0 {
		t.Errorf("gaps %q, open %d, flows %d", res.Gaps, len(res.Open), len(res.Dataset.Flows))
	}
}
