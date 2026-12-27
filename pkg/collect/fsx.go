// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// Amazon FSx for Lustre gives no lctl on the server. What a client may do is
// read from saved output of "aws fsx describe-file-systems":
// https://docs.aws.amazon.com/fsx/latest/APIReference/API_DescribeFileSystems.html
// https://docs.aws.amazon.com/fsx/latest/APIReference/API_LustreRootSquashConfiguration.html
// The layout is built from these pages. It was not tried on a real file system.
type fsxOutput struct {
	FileSystems *[]struct {
		FileSystemID        string `json:"FileSystemId"`
		FileSystemType      string
		Lifecycle           string
		LustreConfiguration *struct {
			RootSquashConfiguration *struct {
				RootSquash   *string
				NoSquashNids json.RawMessage
			}
		}
	}
	NextToken string
}

// isFSx tells what AWS printed from the output of lctl get_param, which never
// starts with a brace. A file named .json is meant as the former, also when it
// is empty or cannot be read. A byte order mark does not hide the brace.
func isFSx(name string, data []byte) bool {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	return bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) || strings.HasSuffix(strings.ToLower(name), ".json")
}

// The other types of file system that AWS lists. Only they are passed over.
var fsxOtherTypes = []string{"WINDOWS", "ONTAP", "OPENZFS"}

// maxSquashID is the largest ID that RootSquash takes.
const maxSquashID = 4294967294

// fsx reads one saved file. A file system that is listed twice counts with
// whatever gives a client more.
func (l *lustreState) fsx(file string, data []byte) {
	dec := json.NewDecoder(bytes.NewReader(data))
	for n := 0; ; n++ {
		var raw json.RawMessage
		var out fsxOutput
		err := dec.Decode(&raw)
		if errors.Is(err, io.EOF) {
			if n == 0 {
				l.g.add("%s holds no FileSystems list: it is empty", file)
			}
			return
		}
		if err == nil {
			err = json.Unmarshal(raw, &out)
		}
		if err != nil {
			l.g.add("%s is not the JSON that aws fsx describe-file-systems --output json prints, or it is cut, so all of it or its end was not judged", file)
			return
		}
		// What can be judged still is: a repeated key only takes away that
		// the scan is complete.
		if repeatedKey(raw) {
			l.g.add("%s gives a key twice in one object, so what it says is not certain", file)
		}
		if out.FileSystems == nil {
			l.g.add("%s holds no FileSystems list, as aws fsx describe-file-systems prints it", file)
			continue
		}
		if out.NextToken != "" {
			l.g.add("%s has a NextToken, so the list is cut and more file systems exist", file)
		}
		for _, fs := range *out.FileSystems {
			switch {
			case fs.FileSystemType == "":
				l.g.add("%s has a file system without FileSystemType", file)
				continue
			case slices.Contains(fsxOtherTypes, fs.FileSystemType):
				continue
			case fs.FileSystemType != "LUSTRE":
				l.g.add("%s has a file system of the type %s, which is not known, so it was not judged", file, Printable(fs.FileSystemType))
				continue
			case fs.FileSystemID == "":
				l.g.add("%s has a Lustre file system without FileSystemId", file)
				continue
			}
			name := nfsName(fs.FileSystemID)
			switch fs.Lifecycle {
			case "AVAILABLE":
			case "":
				l.g.add("%s: %s has no Lifecycle, so its state is not known", file, name)
			default:
				l.g.add("%s: %s is %s, not AVAILABLE", file, name, Printable(fs.Lifecycle))
			}
			cfg := fs.LustreConfiguration
			if cfg == nil {
				l.g.add("%s: %s has no LustreConfiguration, so its root squash was not judged", file, name)
				continue
			}
			t := l.fsxTargets[name]
			if t == nil {
				if len(l.fsxTargets) == lustreMaxTargets {
					l.g.add("%s names more file systems than are read", file)
					return
				}
				t = &lustreTarget{exemptions: map[string]model.LustreNID{}, adminExemptions: map[string]string{}}
				l.fsxTargets[name] = t
			}
			// AWS documents root squash as off unless it is configured.
			squash := cfg.RootSquashConfiguration
			if squash == nil || squash.RootSquash == nil {
				t.off, t.unset = true, true
			} else {
				uid, gid, _ := strings.Cut(*squash.RootSquash, ":")
				u, err := strconv.ParseUint(uid, 10, 32)
				g, gerr := strconv.ParseUint(gid, 10, 32)
				switch {
				case err != nil || gerr != nil || u > maxSquashID || g > maxSquashID:
					l.g.add("%s: %s has a RootSquash that is not uid:gid", file, name)
					t.squashUnknown = true
				case u == 0:
					t.off = true
				case g == 0:
					// AWS asks for two IDs that are not 0 and does not say
					// what one of them does.
					l.g.add("%s: %s has a RootSquash with group 0, which AWS does not document, so it was not judged", file, name)
					t.squashUnknown = true
				}
			}
			if squash == nil || len(squash.NoSquashNids) == 0 {
				continue
			}
			// The API page says a list. The example on the root squash page
			// shows one string with spaces, so both are read.
			// https://docs.aws.amazon.com/fsx/latest/LustreGuide/root-squash.html
			var nids []string
			var one string
			bad := func(why string) { l.g.add("%s: %s %s", file, name, why) }
			if json.Unmarshal(squash.NoSquashNids, &one) == nil {
				nids = strings.Fields(one)
			} else if json.Unmarshal(squash.NoSquashNids, &nids) != nil {
				bad("has NoSquashNids that are not a list")
				t.exemptUnknown = true
			}
			if len(nids) > 0 && !l.exempt(t, strings.Join(nids, " "), bad) {
				t.exemptUnknown = true
			}
		}
	}
}

func (l *lustreState) fsxResources() []model.Resource {
	var out []model.Resource
	for _, name := range slices.Sorted(maps.Keys(l.fsxTargets)) {
		t := l.fsxTargets[name]
		fs := model.LustreFSx{SquashOff: t.off, Unset: t.unset, SquashKnown: !t.squashUnknown,
			AdminExempt: slices.Sorted(maps.Values(t.adminExemptions))}
		for _, k := range slices.Sorted(maps.Keys(t.exemptions)) {
			fs.Exempt = append(fs.Exempt, t.exemptions[k])
		}
		out = append(out, model.Resource{
			"kind":     model.KindLustreFSx,
			"metadata": map[string]any{"name": name},
			"spec":     map[string]any{"fileSystem": fs},
		})
	}
	return out
}
