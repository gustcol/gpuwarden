// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package model

// Resource kinds of a BlueField scan (gpuwarden scan --bluefield-dir). The
// last two hold no object: they name the inputs that could not be read.
const (
	KindBlueFieldCard = "BlueFieldCard" // one per card, with a BlueFieldCard in spec.card

	KindBlueFieldCards = "BlueFieldCards" // no saved output of any card was read
	KindBlueFieldGaps  = "BlueFieldInput" // part of the input was missing or not understood
)

// BlueFieldCard is what the saved output says that gives the host control of a
// card. What was not read is not here: it is noted as a gap of the input.
type BlueFieldCard struct {
	// Privileged and RShim are host columns of mlxprivhost query: the hosts
	// that are PRIVILEGED, and the RESTRICTED hosts that still have RShim.
	Privileged, RShim []int
	// NICNow and NICNext say that mlxconfig shows NIC mode, in the current
	// column and in the next boot column.
	NICNow, NICNext bool
	// HostOwned are the settings that give the host a part of the card that
	// its Arm side owns in DPU mode, now or from the next boot.
	HostOwned []string
	// SeparatedHost says that mlxconfig shows separated host mode.
	SeparatedHost bool
}
