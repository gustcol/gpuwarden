// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"os"
	"slices"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// The saved files of one card are BlueFieldFilePrivhost and
// BlueFieldFileConfig followed by a name the operator picks and ".txt".
const (
	BlueFieldFilePrivhost = "mlxprivhost-" // mlxprivhost -d <device> q
	BlueFieldFileConfig   = "mlxconfig-"   // mlxconfig -d <device> -e q

	blueFieldMaxFile  = 1 << 20
	blueFieldMaxTotal = 64 << 20
	blueFieldMaxFiles = 8192
	blueFieldMaxHosts = 64
)

// BlueFieldFromDir reads saved output of mlxprivhost and mlxconfig about
// BlueField cards. It never runs a tool and never touches a card. What is
// missing or not understood is noted in PartlyRead or NotCollected, so it can
// never read as a restricted card.
func BlueFieldFromDir(dir string) (*Result, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	res := &Result{NotCollected: map[string]bool{}, PartlyRead: map[string]bool{}, Details: map[string]string{}}
	var g gaps
	type saved struct{ privhost, config string }
	cards := map[string]*saved{}
	files := 0
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		if files == blueFieldMaxFiles {
			g.add("the folder holds more than %d files, and the rest was not read", blueFieldMaxFiles)
			break
		}
		files++
		stem, txt := strings.CutSuffix(name, ".txt")
		card, privhost := strings.CutPrefix(stem, BlueFieldFilePrivhost)
		config := false
		if !privhost {
			card, config = strings.CutPrefix(stem, BlueFieldFileConfig)
		}
		if !txt || card == "" || !privhost && !config {
			g.add("%s is not named %s<card>.txt or %s<card>.txt and was not read", Printable(name), BlueFieldFilePrivhost, BlueFieldFileConfig)
			continue
		}
		if cards[card] == nil {
			cards[card] = &saved{}
		}
		if privhost {
			cards[card].privhost = name
		} else {
			cards[card].config = name
		}
	}

	total := 0
	read := func(card, prefix, name string) (string, bool) {
		if name == "" {
			g.add("card %s: %s%s.txt is missing", Printable(card), prefix, Printable(card))
			return "", false
		}
		if total > blueFieldMaxTotal {
			g.add("card %s: the files are larger than %d MiB together, and %s was not read", Printable(card), blueFieldMaxTotal>>20, Printable(name))
			return "", false
		}
		data, err := readFabricFile(dir, name, blueFieldMaxFile)
		if err != nil {
			g.add("%v", err)
			return "", false
		}
		total += len(data)
		if len(data) > 0 && data[len(data)-1] != '\n' {
			g.add("the last line of %s has no end, so it may be cut off", Printable(name))
		}
		return string(data), true
	}
	names := make([]string, 0, len(cards))
	for name := range cards {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		var card model.BlueFieldCard
		if data, ok := read(name, BlueFieldFilePrivhost, cards[name].privhost); ok {
			if why := parsePrivhost(data, &card); why != "" {
				g.add("%s %s", Printable(cards[name].privhost), why)
			}
		}
		if data, ok := read(name, BlueFieldFileConfig, cards[name].config); ok {
			if why := parseMlxconfig(data, &card); why != "" {
				g.add("%s %s", Printable(cards[name].config), why)
			}
		}
		res.Resources = append(res.Resources, model.Resource{
			"kind":     model.KindBlueFieldCard,
			"metadata": map[string]any{"name": nfsName(name)},
			"spec":     map[string]any{"card": card},
		})
	}
	if len(cards) == 0 {
		res.NotCollected[model.KindBlueFieldCards] = true
		res.Details[model.KindBlueFieldCards] = append(gaps{"the folder holds no saved output of mlxprivhost or mlxconfig"}, g...).String()
		return res, nil
	}
	if len(g) > 0 {
		res.PartlyRead[model.KindBlueFieldGaps] = true
		res.Details[model.KindBlueFieldGaps] = g.String()
	}
	return res, nil
}

// toolError reports whether a saved output holds an error line of the NVIDIA
// firmware tools, which start with -E-.
func toolError(data string) bool {
	for line := range strings.Lines(data) {
		if strings.HasPrefix(strings.TrimSpace(line), "-E-") {
			return true
		}
	}
	return false
}

// parsePrivhost reads the output of mlxprivhost query (mstprivhost in mstflint
// prints the same): a "level" line and the port functions below it, with one
// column per host when the card's Arm side asks with --full.
// Output without its "host index" line, which only --full prints, is not judged.
// https://github.com/Mellanox/mstflint/blob/master/mlxconfig/mstprivhost.py
// https://docs.nvidia.com/networking/display/mftv4250/mlxprivhost+-+nic+configuration+by+the+host+restriction+tool+(zero+trust+mode)
//
// What was read is added to card even when the rest was not, so that a cut or
// odd file never takes a finding away. It returns why the output is not
// complete, or "".
func parsePrivhost(data string, card *model.BlueFieldCard) (why string) {
	var levels []string // of the block that is being read
	// seen are the port function lines of the block.
	var seen map[string]bool
	hosts, blocks := 0, 0
	bad := func(s string) {
		if why == "" {
			why = s
		}
	}
	end := func() {
		if seen != nil && len(seen) < len(blueFieldPorts) {
			bad("does not hold all the port functions below a level line")
		}
		seen = nil
	}
	for line := range strings.Lines(data) {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key, values := strings.TrimSpace(key), strings.Fields(value)
		switch {
		case key == "host index":
			end()
			hosts = len(values)
		case key == "level":
			end()
			if len(values) == 0 || len(values) > blueFieldMaxHosts {
				bad("has a level line that was not understood")
				continue
			}
			// Only the query with --full prints the host index. Without it
			// only host 0 is shown.
			if len(values) != hosts {
				bad("does not show a level for every host of a host index line (query with --full on the card's Arm side)")
			}
			hosts = 0
			levels, seen = values, map[string]bool{}
			blocks++
			for i, v := range values {
				switch v {
				case "PRIVILEGED":
					card.Privileged = addHost(card.Privileged, i)
				case "RESTRICTED":
				default:
					bad("has a level that is neither PRIVILEGED nor RESTRICTED")
				}
			}
		case slices.Contains(blueFieldPorts, key):
			if seen == nil || seen[key] || len(values) != len(levels) {
				bad("has a " + key + " line that does not fit a level line")
				continue
			}
			seen[key] = true
			for i, v := range values {
				switch {
				case v != "TRUE" && v != "FALSE":
					bad("has a " + key + " value that is neither TRUE nor FALSE")
				case key == "disable_rshim" && v == "FALSE" && levels[i] == "RESTRICTED":
					card.RShim = addHost(card.RShim, i)
				}
			}
		}
	}
	end()
	switch {
	case toolError(data):
		bad("holds an error of the tool")
	case blocks == 0:
		bad("holds no output of mlxprivhost query")
	}
	return why
}

func addHost(hosts []int, i int) []int {
	if slices.Contains(hosts, i) {
		return hosts
	}
	return append(hosts, i)
}

// The port functions that mlxprivhost prints below a level.
var blueFieldPorts = []string{"disable_rshim", "disable_tracer", "disable_port_owner", "disable_counter_rd"}

// The settings that say who owns the embedded switch and its pages. In DPU
// mode the card's Arm side does (ECPF).
var blueFieldOwners = []string{"INTERNAL_CPU_PAGE_SUPPLIER", "INTERNAL_CPU_ESWITCH_MANAGER", "INTERNAL_CPU_IB_VPORT0"}
var blueFieldOwner = map[string]bool{"ECPF(0)": false, "EXT_HOST_PF(1)": true} // true is the host

// The values of the two settings that say the mode. NVIDIA's pages also print
// EMBBEDDED_CPU.
var (
	blueFieldOffload = map[string]bool{"ENABLED(0)": false, "DISABLED(1)": true} // true is NIC mode
	blueFieldModel   = map[string]bool{"EMBEDDED_CPU(1)": false, "EMBBEDDED_CPU(1)": false, "SEPARATED_HOST(0)": true}
)

// parseMlxconfig reads the output of mlxconfig query. A setting line may start
// with "*" (next boot differs) and "RO" (read only), and the header says which
// columns follow the name. With -e they are Default, Current and Next Boot.
// https://github.com/Mellanox/mstflint/blob/master/mlxconfig/mlxcfg_ui.cpp
// https://networking-docs.nvidia.com/bluefieldbmc/26.07/bluefield-modes-of-operation-configuration
// (INTERNAL_CPU_OFFLOAD_ENGINE: ENABLED(0) is DPU mode, DISABLED(1) NIC mode)
func parseMlxconfig(data string, card *model.BlueFieldCard) (why string) {
	var columns []string
	// Each device section needs a header and the mode setting of its own.
	sections, modes, devices := 0, 0, 0
	current, blueField := true, false
	// found are the settings of the section that is being read.
	found := map[string]bool{}
	bad := func(s string) {
		if why == "" {
			why = s
		}
	}
	end := func() {
		if found["INTERNAL_CPU_OFFLOAD_ENGINE"] {
			modes++
			for _, name := range blueFieldOwners {
				if !found[name] {
					bad("does not show " + name + ", so it is not known who owns the card's switch")
				}
			}
		}
		clear(found)
	}
	for line := range strings.Lines(data) {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) > 1 && f[0] == "Device" && f[1] == "type:" {
			devices++
			blueField = len(f) == 3 && strings.HasPrefix(f[2], "BlueField")
			continue
		}
		if f[0] == "Device" && len(f) == 2 && strings.HasPrefix(f[1], "#") {
			end()
			columns = nil
			continue
		}
		if f[0] == "Configurations:" {
			end()
			columns = nil
			sections++
			// "Next Boot" is one column of two words.
			for i := 1; i < len(f); i++ {
				if f[i] == "Next" && i+1 < len(f) && f[i+1] == "Boot" {
					columns = append(columns, "Next Boot")
					i++
					continue
				}
				columns = append(columns, f[i])
			}
			if !slices.Contains(columns, "Next Boot") {
				bad("has a Configurations line without a Next Boot column")
				columns = nil
			} else if !slices.Contains(columns, "Current") {
				current = false
			}
			continue
		}
		if f[0] == "*" || f[0] == "RO" || f[0] == "*RO" {
			f = f[1:]
			if len(f) > 0 && f[0] == "RO" {
				f = f[1:]
			}
		}
		if len(f) == 0 || f[0] != "INTERNAL_CPU_OFFLOAD_ENGINE" && f[0] != "INTERNAL_CPU_MODEL" && !slices.Contains(blueFieldOwners, f[0]) {
			continue
		}
		name, values := f[0], f[1:]
		if columns == nil || len(values) != len(columns) {
			bad("has a " + name + " line that does not fit a Configurations line")
			continue
		}
		owner := slices.Contains(blueFieldOwners, name)
		known := blueFieldOffload
		switch {
		case name == "INTERNAL_CPU_MODEL":
			known = blueFieldModel
		case owner:
			known = blueFieldOwner
		}
		for i, column := range columns {
			if column != "Current" && column != "Next Boot" {
				continue
			}
			weak, ok := known[values[i]]
			switch {
			case !ok:
				bad("has a value of " + name + " that was not understood")
				continue
			case owner:
				if weak && !slices.Contains(card.HostOwned, name) {
					card.HostOwned = append(card.HostOwned, name)
				}
			case name == "INTERNAL_CPU_MODEL":
				card.SeparatedHost = card.SeparatedHost || weak
			case column == "Current":
				card.NICNow = card.NICNow || weak
			default:
				card.NICNext = card.NICNext || weak
			}
		}
		found[name] = true
	}
	end()
	slices.Sort(card.HostOwned)
	switch {
	case toolError(data):
		bad("holds an error of the tool")
	case sections == 0:
		bad("holds no output of mlxconfig query")
	case devices != 1 || sections != 1 || !blueField:
		bad("is not the output for exactly one BlueField device (query with -d)")
	case modes != sections:
		bad("does not show INTERNAL_CPU_OFFLOAD_ENGINE, so the mode is not known")
	case !current:
		bad("shows no current values (query with -e), so the mode the card runs in is not known")
	}
	return why
}
