// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	_ "embed"
	"fmt"
	"strconv"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// PlatformBlueField is the platform of a scan made with --bluefield-dir.
const PlatformBlueField = "bluefield"

//go:embed bluefield.yaml
var blueFieldCatalogue []byte

// DefaultBlueField returns the rules for saved BlueField card settings.
func DefaultBlueField() ([]Rule, error) { return Load(blueFieldCatalogue) }

func init() {
	for check, run := range map[string]func(model.BlueFieldCard) (key, message string){
		"bluefield-host-trusted": blueFieldHostTrusted,
		"bluefield-nic-mode":     blueFieldNICMode,
		"bluefield-rshim":        blueFieldRShim,
	} {
		scanChecks[check] = scanCheck{run: func(c *scanInput) []hit {
			var out []hit
			for _, r := range c.all {
				if r.Kind() != model.KindBlueFieldCard {
					continue
				}
				card, _ := model.Map(r, "spec")["card"].(model.BlueFieldCard)
				if key, message := run(card); key != "" {
					out = append(out, hit{res: r, key: key, message: message})
				}
			}
			return out
		}}
		checkNeeds[check] = []string{model.KindBlueFieldCards}
		checkPartial[check] = []string{model.KindBlueFieldGaps}
	}
}

// nicOnly says that the card runs in NIC mode and stays in it, which GPW-086
// reports. A restriction level says nothing more about such a card.
func nicOnly(card model.BlueFieldCard) bool { return card.NICNow && card.NICNext }

func hostList(hosts []int) string {
	out := make([]string, len(hosts))
	for i, h := range hosts {
		out[i] = strconv.Itoa(h)
	}
	return strings.Join(out, ",")
}

// blueFieldHostTrusted is GPW-085.
func blueFieldHostTrusted(card model.BlueFieldCard) (key, message string) {
	var why []string
	if len(card.Privileged) > 0 && !nicOnly(card) {
		key = "privileged " + hostList(card.Privileged)
		why = append(why, fmt.Sprintf("mlxprivhost shows host %s as PRIVILEGED", hostList(card.Privileged)))
	}
	if len(card.HostOwned) > 0 && !nicOnly(card) {
		owned := strings.Join(card.HostOwned, ",")
		key = strings.TrimSpace(key + " host owns " + owned)
		why = append(why, "mlxconfig shows "+owned+" as EXT_HOST_PF, so the host owns that part of the card")
	}
	if card.SeparatedHost {
		key = strings.TrimSpace(key + " separated host")
		why = append(why, "mlxconfig shows separated host mode")
	}
	if key == "" {
		return "", ""
	}
	return key, "The card trusts its host: " + strings.Join(why, ", and ") +
		". Root on the host can change the network isolation the card is meant to enforce"
}

// blueFieldNICMode is GPW-086.
func blueFieldNICMode(card model.BlueFieldCard) (key, message string) {
	var when string
	switch {
	case card.NICNow:
		when = "runs in NIC mode"
	case card.NICNext:
		when = "is set to NIC mode from the next boot"
	default:
		return "", ""
	}
	return "nic mode", "The card " + when + ". In NIC mode it is a plain network adapter that the host controls, so it enforces no isolation of its own"
}

// blueFieldRShim is GPW-087.
func blueFieldRShim(card model.BlueFieldCard) (key, message string) {
	if len(card.RShim) == 0 || nicOnly(card) {
		return "", ""
	}
	return "rshim " + hostList(card.RShim), fmt.Sprintf("Host %s is RESTRICTED but still has the RShim interface (disable_rshim FALSE). "+
		"Root there can reach the card's Arm side through it and load a boot image", hostList(card.RShim))
}
