// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// File names inside a --nvlink-dir directory, one NVLink domain per folder.
// The list holds what `nv show sdn partition` printed on an NVLink switch, and
// each partition-<id>.txt what `nv show sdn partition <id>` printed.
const (
	NVLinkFileList    = "partitions.txt"
	NVLinkFileTenants = "tenants.yaml"
)

// NVLinkDefaultPartition is the ID of the default partition (0x7ffe). See
// https://docs.nvidia.com/multi-node-nvlink-systems/partition-guide-v1-2.pdf,
// sections 2.1 and 4.2.4.
const NVLinkDefaultPartition = 32766

const (
	nvlinkMaxFile       = 1 << 20
	nvlinkMaxTotal      = 16 << 20
	nvlinkMaxPartitions = 4096
	nvlinkMaxGPUs       = 1 << 16 // rows over all partitions
	nvlinkMaxEntries    = 10000   // entries of tenants.yaml
	// A compute tray of GB200 NVL72 has 4 GPUs.
	nvlinkTrayGPUs    = 4
	nvlinkMaxTrayGPUs = 64
)

var (
	nvlinkDetailName = regexp.MustCompile(`^partition-([1-9][0-9]{0,8})\.txt$`)
	// A saved terminal line may start with the command and its prompt.
	nvlinkPrompt   = regexp.MustCompile(`^(?:\S*[$#] *)?nv show sdn partition(?: +([0-9]{1,9}))?$`)
	nvlinkLocation = regexp.MustCompile(`^([0-9]{1,9})\.([0-9]{1,9})\.([0-9]{1,9})(?:\.([0-9]{1,9}))?$`)
	// The published output indents rows with spaces and a tab. What follows the
	// location is taken as the UUID only when it is one number.
	nvlinkRow     = regexp.MustCompile(`^[ \t]*([0-9.]+)(?:[ \t]+(.*))?$`)
	nvlinkAttr    = regexp.MustCompile(`^([a-z][a-z-]*)[ \t]+(\S.*)$`)
	nvlinkListRow = regexp.MustCompile(`^([0-9]{1,9})[ \t]+\S`)
	// Num of GPUs, Health, Resiliency mode, Multicast groups limit. The name
	// comes first and may hold anything, so the last match counts.
	nvlinkListCount = regexp.MustCompile(`^[0-9]+[ \t]+(?:(.*)[ \t]+)?([0-9]{1,9})[ \t]+[a-z_]+[ \t]+[a-z_]+[ \t]+[0-9]+(?:[ \t]+\S.*)?$`)
)

// nvlinkPlace reads chassis.slot.host.gpu, or chassis.slot.host for every GPU
// of one compute tray, and writes it without leading zeros.
func nvlinkPlace(s string) (place string, gpu, ok bool) {
	m := nvlinkLocation.FindStringSubmatch(s)
	if m == nil {
		return "", false, false
	}
	parts := m[1:4]
	if m[4] != "" {
		parts = m[1:5]
	}
	for i, p := range parts {
		n, _ := strconv.Atoi(p)
		parts[i] = strconv.Itoa(n)
	}
	return strings.Join(parts, "."), m[4] != "", true
}

// nvlinkOwner is one entry of tenants.yaml.
type nvlinkOwner struct {
	tenant string // "" for infrastructure
	key    string // a location, a compute tray or "uuid <n>"
	used   bool
	// want is the number of GPUs a tray entry expects, 0 for another entry.
	want int
	seen map[string]bool // locations of the tray in the saved partitions
}

type nvlinkTenantsFile struct {
	Tenants        map[string][]nvlinkEntry `yaml:"tenants"`
	Infrastructure []nvlinkEntry            `yaml:"infrastructure"`
}

type nvlinkEntry struct {
	Location string `yaml:"location"`
	UUID     string `yaml:"uuid"`
	GPUs     *int   `yaml:"gpus"` // of a tray that does not have 4
}

// parseNVLinkTenants reads tenants.yaml. It also returns the tenants that
// have no entry. Errors do not quote the file.
func parseNVLinkTenants(data []byte) (map[string]*nvlinkOwner, []string, error) {
	var f nvlinkTenantsFile
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, nil, errors.New("tenants.yaml is not in the expected format")
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, nil, errors.New("tenants.yaml holds more than one document")
	}
	if len(f.Tenants) == 0 {
		return nil, nil, errors.New("tenants.yaml lists no tenant")
	}
	out := map[string]*nvlinkOwner{}
	add := func(tenant string, entries []nvlinkEntry) error {
		for _, e := range entries {
			var key string
			want := 0
			switch {
			case (e.Location == "") == (e.UUID == ""):
				return errors.New("tenants.yaml needs a location or a uuid in each entry, and not both")
			case e.Location != "":
				place, gpu, ok := nvlinkPlace(e.Location)
				if !ok {
					return errors.New("tenants.yaml has a location that is not chassis.slot.host or chassis.slot.host.gpu")
				}
				key = place
				if !gpu {
					want = nvlinkTrayGPUs
				}
			default:
				digits, base := e.UUID, 10
				if h, ok := strings.CutPrefix(digits, "0x"); ok {
					digits, base = h, 16
				}
				n, err := strconv.ParseUint(digits, base, 64)
				if err != nil || n == 0 {
					return errors.New("tenants.yaml has a uuid that is not the GPU UID as a number")
				}
				key = "uuid " + strconv.FormatUint(n, 10)
			}
			if e.GPUs != nil {
				if want == 0 || *e.GPUs < 1 || *e.GPUs > nvlinkMaxTrayGPUs {
					return fmt.Errorf("tenants.yaml: gpus is a number from 1 to %d on a compute tray entry", nvlinkMaxTrayGPUs)
				}
				want = *e.GPUs
			}
			if out[key] != nil {
				return fmt.Errorf("tenants.yaml lists %s twice", key)
			}
			if len(out) >= nvlinkMaxEntries {
				return fmt.Errorf("tenants.yaml has more than %d entries", nvlinkMaxEntries)
			}
			out[key] = &nvlinkOwner{tenant: tenant, key: key, want: want, seen: map[string]bool{}}
		}
		return nil
	}
	names := make([]string, 0, len(f.Tenants))
	for name := range f.Tenants {
		if name == "" {
			return nil, nil, errors.New("tenants.yaml has a tenant without a name")
		}
		names = append(names, name)
	}
	sort.Strings(names)
	var empty []string
	for _, name := range names {
		if len(f.Tenants[name]) == 0 {
			empty = append(empty, name)
		}
		if err := add(name, f.Tenants[name]); err != nil {
			return nil, nil, err
		}
	}
	if err := add("", f.Infrastructure); err != nil {
		return nil, nil, err
	}
	return out, empty, nil
}

type nvlinkGPU struct {
	location string
	uuid     uint64
}

// nvlinkDetail is what `nv show sdn partition <id>` printed for one partition.
// The layout is the one of section 4.2 of the partition guide:
// https://docs.nvidia.com/multi-node-nvlink-systems/partition-guide-v1-2.pdf
type nvlinkDetail struct {
	name  string // its spaces made single
	count int    // num-gpus, -1 when it was not read
	gpus  []nvlinkGPU
}

// nvlinkText splits a saved output into lines without trailing spaces. cut
// says that the text stops in the middle of a line.
func nvlinkText(data []byte) (lines []string, cut bool) {
	lines = strings.Split(string(data), "\n")
	cut = lines[len(lines)-1] != ""
	for i := range lines {
		lines[i] = strings.TrimRight(lines[i], " \t\r")
	}
	return lines, cut
}

func nvlinkRule(line string) bool { return strings.Trim(line, "-= \t") == "" }

// parseNVLinkDetail reads one partition. The rows it returns were all read,
// also when there are gaps: a gap says that something else may be missing.
func parseNVLinkDetail(data []byte, id int) (nvlinkDetail, gaps) {
	d := nvlinkDetail{count: -1}
	var g gaps
	lines, cut := nvlinkText(data)
	if cut {
		g.add("it ends in the middle of a line")
		lines = lines[:len(lines)-1] // half a number must not name a GPU
	}
	locations, headers, unknown, blankType := false, 0, 0, 0
	seenGPU := map[nvlinkGPU]bool{}
	seenAt, seenUUID := map[string]bool{}, map[uint64]bool{}
	for i, line := range lines {
		if m := nvlinkPrompt.FindStringSubmatch(line); m != nil {
			if n, _ := strconv.Atoi(m[1]); n != id {
				return nvlinkDetail{count: -1}, append(g, "it holds the output of another command or partition")
			}
			continue
		}
		field := strings.Join(strings.Fields(line), " ")
		switch {
		case nvlinkRule(line):
		case field == "operational":
			headers++
			if headers > 1 {
				return d, append(g, "it holds more than one output")
			}
		case line == "locations":
			if locations {
				return d, append(g, "it holds more than one list of locations")
			}
			locations = true
		case !locations:
			m := nvlinkAttr.FindStringSubmatch(line)
			switch {
			// Judged below: only a partition without GPUs has no type.
			case line == "partition-type":
				blankType = i + 1
			case m == nil:
				unknown = cmpFirst(unknown, i+1)
			case m[1] == "name":
				d.name = strings.Join(strings.Fields(m[2]), " ")
			case m[1] == "num-gpus":
				n, err := strconv.Atoi(m[2])
				if err != nil || n < 0 || d.count >= 0 && d.count != n {
					g.add("num-gpus was not understood")
					continue
				}
				d.count = n
			}
		case field == "GPU Location UUID":
		default:
			m := nvlinkRow.FindStringSubmatch(line)
			var gpu nvlinkGPU
			ok := false
			if m != nil {
				var full bool
				gpu.location, full, ok = nvlinkPlace(m[1])
				ok = ok && full
				// A hex UUID or another column leaves the location alone:
				// which field is the UUID would be a guess.
				if n, err := strconv.ParseUint(m[2], 10, 64); ok && err == nil {
					gpu.uuid = n
				}
			}
			switch {
			case !ok:
				unknown = cmpFirst(unknown, i+1)
			case seenGPU[gpu]:
				g.add("GPU %s is listed twice", gpu.location)
			case len(d.gpus) >= nvlinkMaxGPUs:
				return d, append(g, "it lists more GPUs than are judged")
			default:
				if gpu.uuid == 0 {
					g.add("GPU %s has no UUID that was understood", gpu.location)
				}
				// One location with two UUIDs, or one UUID in two places:
				// both rows stay, as either may hold a tenant.
				if seenAt[gpu.location] || gpu.uuid != 0 && seenUUID[gpu.uuid] {
					g.add("the location or UUID of GPU %s is in two rows", gpu.location)
				}
				seenGPU[gpu], seenAt[gpu.location], seenUUID[gpu.uuid] = true, true, true
				d.gpus = append(d.gpus, gpu)
			}
		}
	}
	// NVIDIA's published list shows no type for a partition with no GPUs.
	if blankType > 0 && (d.count != 0 || len(d.gpus) > 0) {
		unknown = cmpFirst(unknown, blankType)
	}
	if unknown > 0 {
		g.add("line %d and maybe others were not understood", unknown)
	}
	switch {
	case d.count < 0:
		g.add("num-gpus was not read, so it is not known whether the list is whole")
	case d.count != len(d.gpus):
		g.add("num-gpus is %d and %d GPUs were read", d.count, len(d.gpus))
	}
	return d, g
}

func cmpFirst(have, line int) int {
	if have == 0 {
		return line
	}
	return have
}

// nvlinkListed is what the list says of one partition.
type nvlinkListed struct {
	name  string // its spaces made single
	count int    // -1 when the row was not understood, and name is then unknown
}

// parseNVLinkList reads `nv show sdn partition`.
func parseNVLinkList(data []byte) (map[int]nvlinkListed, gaps) {
	out := map[int]nvlinkListed{}
	var g gaps
	lines, cut := nvlinkText(data)
	if cut {
		g.add("it ends in the middle of a line")
		lines = lines[:len(lines)-1]
	}
	header, unknown := false, 0
	for i, line := range lines {
		if m := nvlinkPrompt.FindStringSubmatch(line); m != nil && m[1] == "" {
			continue
		}
		f := strings.Fields(line)
		switch {
		case nvlinkRule(line):
		case len(f) > 1 && f[0] == "ID" && f[1] == "Name":
			if header {
				g.add("it holds more than one output")
			}
			header = true
		// The rest of a header or row that a narrow terminal wrapped.
		case header && (f[0] == "limit" || line == "gpuuid_based" || line == "location_based"):
		case header && nvlinkListRow.MatchString(line):
			id, _ := strconv.Atoi(nvlinkListRow.FindStringSubmatch(line)[1])
			p := nvlinkListed{count: -1}
			if m := nvlinkListCount.FindStringSubmatch(line); m != nil {
				p.name = strings.Join(strings.Fields(m[1]), " ")
				p.count, _ = strconv.Atoi(m[2])
			} else {
				g.add("the number of GPUs of partition %d was not understood", id)
			}
			if _, twice := out[id]; twice {
				g.add("partition %d is listed twice", id)
			}
			if len(out) >= nvlinkMaxPartitions {
				return out, append(g, "it lists more partitions than are judged")
			}
			out[id] = p
		default:
			unknown = cmpFirst(unknown, i+1)
		}
	}
	if unknown > 0 {
		g.add("line %d and maybe others were not understood", unknown)
	}
	if !header {
		g.add("it does not have the header of the partition list")
	}
	return out, g
}

// NVLinkFromDir reads saved NVLink partitions of one NVLink domain and
// tenants.yaml. It never contacts a switch. What is missing or not understood
// ends up in NotCollected or PartlyRead, so it can never read as clean.
func NVLinkFromDir(dir string) (*Result, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	res := &Result{NotCollected: map[string]bool{}, PartlyRead: map[string]bool{}, Details: map[string]string{}}
	var g gaps

	owners := map[string]*nvlinkOwner{}
	data, err := readFabricFile(dir, NVLinkFileTenants, nvlinkMaxFile)
	if err == nil {
		var o map[string]*nvlinkOwner
		var empty []string
		if o, empty, err = parseNVLinkTenants(data); err == nil {
			owners = o
		}
		for _, name := range empty {
			g.add("%s gives tenant %s no entry", NVLinkFileTenants, Printable(name))
		}
	}
	if err != nil {
		g.add("%v, so it is not known whose the GPUs are", err)
	}
	var tenantNames []string
	for _, o := range owners {
		tenantNames = append(tenantNames, o.tenant)
	}
	tenantLabels := labels(tenantNames)

	listed := map[int]nvlinkListed{}
	data, err = readFabricFile(dir, NVLinkFileList, nvlinkMaxFile)
	if err != nil {
		g.add("%v, so it is not known whether every partition was saved", err)
	} else {
		var lg gaps
		listed, lg = parseNVLinkList(data)
		for _, gap := range lg {
			g.add("%s: %s", NVLinkFileList, gap)
		}
	}

	var ids []int
	for _, e := range entries {
		if m := nvlinkDetailName.FindStringSubmatch(e.Name()); m != nil {
			id, _ := strconv.Atoi(m[1])
			ids = append(ids, id)
		} else if n := e.Name(); n != NVLinkFileList && strings.HasPrefix(strings.ToLower(n), "partition") {
			g.add("%s was not read: a partition file is named partition-<id>.txt", Printable(n))
		}
	}
	slices.Sort(ids)
	if len(ids) > nvlinkMaxPartitions {
		g.add("more than %d partition files; the rest were not read", nvlinkMaxPartitions)
		ids = ids[:nvlinkMaxPartitions]
	}
	saved := map[int]bool{}
	held := map[string]int{} // a GPU to the partition that lists it
	unlisted, total, rows, judged := 0, 0, 0, 0
	for _, id := range ids {
		saved[id] = true
		name := fmt.Sprintf("partition-%d.txt", id)
		data, err := readFabricFile(dir, name, nvlinkMaxFile)
		if err != nil {
			g.add("%v", err)
			continue
		}
		if total += len(data); total > nvlinkMaxTotal {
			g.add("the partition files are larger than %d MiB together; the rest were not read", nvlinkMaxTotal>>20)
			break
		}
		d, dg := parseNVLinkDetail(data, id)
		for _, gap := range dg {
			g.add("%s: %s", name, gap)
		}
		if rows += len(d.gpus); rows > nvlinkMaxGPUs {
			g.add("more than %d GPU rows; the rest were not judged", nvlinkMaxGPUs)
			break
		}
		p, ok := listed[id]
		switch {
		case !ok:
			g.add("%s does not list partition %d", NVLinkFileList, id)
		case p.count < 0:
		default:
			if d.count >= 0 && p.count != d.count {
				g.add("%s gives partition %d %d GPUs and %s gives it %d", NVLinkFileList, id, p.count, name, d.count)
			}
			// The one sign that a file was saved under another partition's ID.
			if p.name != d.name {
				g.add("%s and %s give partition %d different names", NVLinkFileList, name, id)
			}
		}
		if len(dg) == 0 || len(d.gpus) > 0 {
			judged++
		}
		var members []model.NVLinkMember
		for _, gpu := range d.gpus {
			// A GPU belongs to one partition at a time.
			keys := []string{"location " + gpu.location}
			if gpu.uuid != 0 {
				keys = append(keys, "uuid "+strconv.FormatUint(gpu.uuid, 10))
			}
			for _, k := range keys {
				if other, ok := held[k]; ok && other != id {
					g.add("GPU %s is in partition %d and partition %d", gpu.location, other, id)
					break
				}
			}
			for _, k := range keys {
				held[k] = id
			}
			match := []string{gpu.location, gpu.location[:strings.LastIndexByte(gpu.location, '.')]}
			if gpu.uuid != 0 {
				match = append(match, keys[1])
			}
			var whose []string
			for _, k := range match {
				if o := owners[k]; o != nil {
					o.used = true
					if o.want > 0 {
						o.seen[gpu.location] = true
					}
					if !slices.Contains(whose, o.tenant) {
						whose = append(whose, o.tenant)
					}
				}
			}
			switch {
			case len(whose) == 0:
				unlisted++
			case len(whose) > 1:
				g.add("%s gives the GPU at %s to more than one owner", NVLinkFileTenants, gpu.location)
			}
			for _, tenant := range whose {
				if tenant != "" {
					members = append(members, model.NVLinkMember{Tenant: tenant, Label: tenantLabels[tenant], Location: gpu.location, UUID: gpu.uuid})
				}
			}
		}
		res.Resources = append(res.Resources, model.Resource{
			"kind":       model.KindNVLinkPartition,
			"apiVersion": "nvlink/v1",
			"metadata":   map[string]any{"name": strconv.Itoa(id)},
			"spec":       map[string]any{"id": id, "label": Printable(d.name), "members": members},
		})
	}
	var missing []int
	for id := range listed {
		if !saved[id] {
			missing = append(missing, id)
		}
	}
	slices.Sort(missing)
	for _, id := range missing {
		g.add("%s lists partition %d and partition-%d.txt was not saved", NVLinkFileList, id, id)
	}
	if unlisted > 0 && len(owners) > 0 {
		g.add("%d GPUs in partitions are not in %s", unlisted, NVLinkFileTenants)
	}
	var unused, short []string
	for _, o := range owners {
		switch {
		case o.tenant == "":
		case !o.used:
			unused = append(unused, o.key)
		case o.want > 0 && len(o.seen) != o.want:
			short = append(short, fmt.Sprintf("%s has %d of %d", o.key, len(o.seen), o.want))
		}
	}
	// A tray is expected whole: a GPU that is not seen may be in a partition
	// that was not saved.
	slices.Sort(short)
	for _, s := range short {
		g.add("tray %s GPUs in the saved partitions (if one is out or not in use, list the others one by one in %s; gpus is for a tray built with another number)", s, NVLinkFileTenants)
	}
	if len(unused) > 0 {
		slices.Sort(unused)
		g.add("%d tenant entries of %s match no GPU in the saved partitions, the first is %s: check for a partition that was not saved or a wrong entry", len(unused), NVLinkFileTenants, unused[0])
	}

	switch {
	// Without a partition or an owner nothing was compared.
	case judged == 0 || len(owners) == 0:
		res.NotCollected[model.KindNVLinkData] = true
		if len(g) == 0 {
			g.add("no partition was saved")
		}
		res.Details[model.KindNVLinkData] = g.String()
	case len(g) > 0:
		res.PartlyRead[model.KindNVLinkGaps] = true
		res.Details[model.KindNVLinkGaps] = g.String()
	}
	return res, nil
}
