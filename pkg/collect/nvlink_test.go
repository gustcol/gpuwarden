// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"testing"
)

func FuzzNVLink(f *testing.F) {
	f.Add([]byte("$ nv show sdn partition 1\n              operational\n---- ----\nname             a\nnum-gpus         1\n\nlocations\n=====\n    GPU Location        UUID\n    ----        ----\n    1.1.1.1             7\n"))
	f.Add([]byte("ID Name Num of GPUs\n--- ---\n32766 Default Partition            64           healthy   adaptive_bandwidth   1024\ngpuuid_based\n"))
	f.Add([]byte("tenants:\n  a:\n    - location: \"1.1.1\"\n    - uuid: \"0x10\"\ninfrastructure:\n  - location: \"1.1.2.1\"\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		d, _ := parseNVLinkDetail(data, 1)
		for _, gpu := range d.gpus {
			if _, full, ok := nvlinkPlace(gpu.location); !ok || !full {
				t.Fatalf("location %q", gpu.location)
			}
		}
		parseNVLinkList(data)
		_, _, _ = parseNVLinkTenants(data)
	})
}
