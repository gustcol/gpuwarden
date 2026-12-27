// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"testing"

	"github.com/gustcol/gpuwarden/pkg/model"
)

func FuzzBlueFieldParsers(f *testing.F) {
	f.Add("level : RESTRICTED\ndisable_rshim : TRUE\n")
	f.Add("level : PRIVILEGED PRIVILEGED\ndisable_rshim : FALSE\n")
	f.Add("Configurations: Current Next Boot\nRO INTERNAL_CPU_OFFLOAD_ENGINE DISABLED(1) ENABLED(0)\n")
	f.Add("Device #1:\nConfigurations: Next Boot\n*RO INTERNAL_CPU_MODEL SEPARATED_HOST(0)\n")
	f.Fuzz(func(t *testing.T, data string) {
		var card model.BlueFieldCard
		parsePrivhost(data, &card)
		parseMlxconfig(data, &card)
	})
}
