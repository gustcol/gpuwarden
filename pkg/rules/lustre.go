// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	_ "embed"
	"fmt"
	"slices"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// PlatformLustre is the platform of a scan made with --lustre-dir.
const PlatformLustre = "lustre"

//go:embed lustre.yaml
var lustreCatalogue []byte

// DefaultLustre returns the rules for saved Lustre server settings.
func DefaultLustre() ([]Rule, error) { return Load(lustreCatalogue) }

// What a check could not judge is noted with wrongType, as it leaves the scan
// incomplete: a clean result would prove nothing.
func init() {
	for check, run := range map[string]func(*scanInput) []hit{
		"lustre-root":       checkLustreRoot,
		"lustre-client-ids": checkLustreClientIDs,
	} {
		scanChecks[check] = scanCheck{run: run}
		checkNeeds[check] = []string{model.KindLustreSettings}
		checkPartial[check] = []string{model.KindLustreGaps}
	}
}

// lustreScan returns the settings of the servers and of every nodemap.
func lustreScan(c *scanInput) (res model.Resource, server model.LustreServer, nodemaps []model.Resource) {
	for _, r := range c.all {
		switch r.Kind() {
		case model.KindLustreServer:
			res = r
			server, _ = model.Map(r, "spec")["server"].(model.LustreServer)
		case model.KindLustreNodemap:
			nodemaps = append(nodemaps, r)
		}
	}
	return res, server, nodemaps
}

// lustreWho says which clients a nodemap holds.
func lustreWho(nm model.LustreNodemap) string {
	if nm.Default {
		return "a client in no other nodemap"
	}
	ranges := make([]string, len(nm.Ranges))
	for i, r := range nm.Ranges {
		ranges[i] = r.Text
	}
	return "a client of nodemap " + nm.Name + " (" + nfsList(ranges) + ")"
}

// lustreRanges names the clients of a nodemap in a key, so that a range added
// later gives a new finding that an accepted one does not cover.
func lustreRanges(nm model.LustreNodemap) string {
	out := make([]string, len(nm.Ranges))
	for i, r := range nm.Ranges {
		out[i] = r.Key
	}
	return nfsSet(out)
}

// lustreApplies reports whether a nodemap holds a client that can mount. It
// notes an offset where the client is not kept to one folder.
func lustreApplies(c *scanInput, nm model.LustreNodemap) bool {
	switch {
	case nm.DenyMount:
		return false
	case nm.Default || len(nm.Ranges) > 0:
		if nm.Offset && (nm.Fenced == nil || !*nm.Fenced) {
			c.sc.wrongType("nodemap %s: it moves IDs by an offset, which was not tried, so what it gives is not judged", nm.Name)
		}
		return true
	case !nm.RangesKnown:
		c.sc.wrongType("nodemap %s: its NID ranges were not read, so it is not known which clients it holds", nm.Name)
	}
	return false
}

// lustreOpen decides whether what a nodemap gives is a finding: a fileset
// keeps it to one folder, and administration hosts may have it.
func lustreOpen(c *scanInput, nm model.LustreNodemap, what string) bool {
	switch {
	case nm.Fenced != nil && *nm.Fenced:
		return false
	case nm.Fenced == nil:
		c.sc.wrongType("nodemap %s: its fileset was not read, so it is not known whether %s reaches more than one folder", nm.Name, what)
	case nm.OffsetOnly:
		// lustreApplies has noted it.
	case nm.AdminOnly && !nm.Default:
		c.sc.uncovered("nodemap %s holds only administration hosts, so %s is not reported for it", nm.Name, what)
	default:
		return true
	}
	return false
}

// lustreSquash splits the targets by what they hold for user 0: squash off, or
// on with NIDs that are exempt. It notes what was not read.
func lustreSquash(c *scanInput, server model.LustreServer) (off []string, exempt []model.LustreNID, on []string, unknown []string) {
	seen := map[string]bool{}
	for _, t := range server.Targets {
		switch {
		case t.SquashOff:
			off = append(off, t.Name)
		default:
			// What was read of a target counts, also when not all was.
			if !t.SquashKnown || !t.ExemptKnown {
				unknown = append(unknown, t.Name)
			}
			if len(t.AdminExempt) > 0 {
				c.sc.uncovered("%s exempts %s from root squash, which are declared administration hosts", t.Name, nfsList(t.AdminExempt))
			}
			for _, n := range t.Exempt {
				if !seen[n.Full] {
					seen[n.Full] = true
					exempt = append(exempt, n)
				}
			}
			if len(t.Exempt) > 0 {
				on = append(on, t.Name)
			}
		}
	}
	if len(server.Targets) == 0 {
		unknown = append(unknown, "the metadata targets")
	}
	return off, exempt, on, unknown
}

// lustrePatterns are the patterns in full, for a key, and as shown.
func lustrePatterns(nids []model.LustreNID) (full, shown []string) {
	for _, n := range nids {
		full, shown = append(full, n.Full), append(shown, n.Text)
	}
	return full, shown
}

// lustreBudget bounds the comparisons of exempt patterns with NID ranges.
const lustreBudget = 1 << 20

// checkLustreRoot (GPW-083): user 0 on a client is user 0 on the files. The
// facts were tried on Lustre 2.17.0 with a client of its own.
func checkLustreRoot(c *scanInput) []hit {
	res, server, nodemaps := lustreScan(c)
	out := checkFSxRoot(c)
	off, exempt, exemptOn, unknown := lustreSquash(c, server)
	notRead := func() {
		if len(unknown) > 0 {
			c.sc.wrongType("root_squash and nosquash_nids were not both read for %s, so it is not known whether root is squashed there", nfsList(unknown))
		}
	}
	if server.NodemapOff {
		notRead()
		full, shown := lustrePatterns(exempt)
		switch {
		case len(off) > 0:
			out = append(out, hit{res: res, key: "squash off", message: fmt.Sprintf(
				"root squash is off on %s and nodemaps are off, so root on any client is root on the file system and reads and changes the files of every tenant", nfsList(off))})
		case len(exempt) > 0:
			out = append(out, hit{res: res, key: "exempt " + nfsSet(full), message: fmt.Sprintf(
				"nodemaps are off and %s exempts %s from root squash, so root there is root on the file system, and these are not declared as administration hosts",
				nfsList(exemptOn), nfsList(shown))})
		}
	}
	if !server.NodemapOn {
		return out
	}
	asked, left := false, lustreBudget
	for _, r := range nodemaps {
		nm, _ := model.Map(r, "spec")["nodemap"].(model.LustreNodemap)
		if !lustreApplies(c, nm) {
			continue
		}
		if nm.CapMask != "" && lustreOpen(c, nm, "what enable_cap_mask gives") {
			c.sc.wrongType("nodemap %s: enable_cap_mask is set and gives %s to every user, which may be all the powers of root, so it is not judged", nm.Name, nm.CapMask)
		}
		// mapped: user 0 stays user 0, and root squash still applies. direct:
		// the idmap turns user 0 into a user that root squash does not look at,
		// and it keeps the powers of root.
		direct, mapped, how := int64(-1), nm.AdminOn, "admin=1 keeps user 0"
		if nm.AdminUnknown && lustreOpen(c, nm, "root access") {
			c.sc.wrongType("nodemap %s: admin_nodemap was not read, so root access is not judged in full", nm.Name)
		}
		if nm.AdminOff || nm.AdminUnknown {
			// Without admin=1 user 0 goes through the idmap, whatever trusted
			// and map_mode say.
			var unread string
			switch {
			case slices.Contains(nm.SquashUIDs, 0):
				unread = "squash_uid is 0, which Lustre 2.17 refuses and was not tried"
			case nm.IdmapUnknown:
				unread = "its idmap was not read in full"
			case len(nm.RootAs) > 0 && (nm.SquashUnknown || len(nm.SquashUIDs) == 0):
				unread = "squash_uid or squash_gid was not read"
			}
			if unread != "" && lustreOpen(c, nm, "root access") {
				c.sc.wrongType("nodemap %s: %s, so root access is not judged in full", nm.Name, unread)
			}
			for _, id := range nm.RootAs {
				// Without an entry for group 0 the client's root has no powers,
				// and as the squash_uid it has none either.
				squashed := !nm.SquashUnknown && len(nm.SquashUIDs) > 0 && !slices.ContainsFunc(nm.SquashUIDs, func(u int64) bool { return u != id })
				switch {
				case len(nm.RootGIDs) == 0 || squashed:
				case id != 0:
					direct = id
				case !mapped:
					mapped, how = true, "the idmap maps user 0 and group 0, and user 0 stays user 0"
				}
			}
		}
		var key string
		switch {
		case direct >= 0:
			how = fmt.Sprintf("the idmap turns user 0 into user %d and maps group 0, so it keeps the powers of root and is not squashed", direct)
			key = fmt.Sprintf("idmap %d ", direct)
		case !mapped:
			continue
		case len(off) > 0:
			how += " and root squash is off on " + nfsList(off)
		default:
			var may []model.LustreNID
			if nm.Default {
				may = exempt
			} else if left >= len(exempt)*len(nm.Ranges) {
				left -= len(exempt) * len(nm.Ranges)
				for _, n := range exempt {
					if slices.ContainsFunc(nm.Ranges, n.Overlaps) {
						may = append(may, n)
					}
				}
			} else if lustreOpen(c, nm, "root access") {
				c.sc.wrongType("nodemap %s: there are too many exempt NIDs and ranges to compare, so root access is not judged", nm.Name)
			}
			if len(may) == 0 {
				if !asked && len(unknown) > 0 && lustreOpen(c, nm, "root access") {
					asked = true
					notRead()
				}
				continue
			}
			full, shown := lustrePatterns(may)
			how += " and " + nfsList(exemptOn) + " exempts " + nfsList(shown) + " from root squash"
			key = "exempt " + nfsSet(full) + " "
		}
		if !lustreOpen(c, nm, "root access") {
			continue
		}
		out = append(out, hit{res: r, key: "root " + key + lustreRanges(nm), message: fmt.Sprintf(
			"root on %s is root on the file system: %s, and there is no fileset that keeps it to one folder", lustreWho(nm), how)})
	}
	return out
}

// noFSx notes that the saved lists of AWS hold nothing this rule reads, so it
// did not pass.
func noFSx(c *scanInput) {
	has := func(kind string) bool {
		return slices.ContainsFunc(c.all, func(r model.Resource) bool { return r.Kind() == kind })
	}
	switch {
	case !has(model.KindLustreFSxNone):
	case has(model.KindLustreServer):
		c.sc.uncovered("the saved output of AWS lists no Lustre file system, so only the output of lctl was judged")
	default:
		c.sc.uncovered("nothing to check: the saved output lists no Lustre file system, which says nothing about other regions or accounts")
	}
}

// checkFSxRoot is GPW-083 for Amazon FSx for Lustre, which has no nodemaps:
// root squash is all that keeps root on a client from the files.
// https://docs.aws.amazon.com/fsx/latest/LustreGuide/root-squash.html
func checkFSxRoot(c *scanInput) []hit {
	noFSx(c)
	var out []hit
	for _, r := range c.all {
		if r.Kind() != model.KindLustreFSx {
			continue
		}
		fs, _ := model.Map(r, "spec")["fileSystem"].(model.LustreFSx)
		name := r.Name()
		if len(fs.AdminExempt) > 0 && !fs.SquashOff {
			c.sc.uncovered("%s exempts %s from root squash, which are declared administration hosts", name, nfsList(fs.AdminExempt))
		}
		full, shown := lustrePatterns(fs.Exempt)
		switch {
		case fs.SquashOff:
			why := "root squash is off on " + name
			if fs.Unset {
				why = "no root squash is configured on " + name + ", and AWS documents that it is off then"
			}
			out = append(out, hit{res: r, key: "squash off", message: fmt.Sprintf(
				"%s, so root on any client that can reach it is root on the file system and reads and changes the files of every tenant", why)})
		case len(fs.Exempt) > 0:
			out = append(out, hit{res: r, key: "exempt " + nfsSet(full), message: fmt.Sprintf(
				"%s exempts %s from root squash, so root there is root on the file system, and these are not declared as administration hosts", name, nfsList(shown))})
		}
	}
	return out
}

// checkLustreClientIDs (GPW-084): the server takes the IDs a client sends, so
// root there can switch to any user.
func checkLustreClientIDs(c *scanInput) []hit {
	res, server, nodemaps := lustreScan(c)
	var out []hit
	noFSx(c)
	if slices.ContainsFunc(c.all, func(r model.Resource) bool { return r.Kind() == model.KindLustreFSx }) {
		c.sc.uncovered("AWS documents no setting of FSx for Lustre that limits which user IDs a client sends, so this is not judged there")
	}
	if server.NodemapOff {
		out = append(out, hit{res: res, key: "nodemap off", message: "nodemaps are off, so Lustre takes the user and group IDs every client sends, and root on any client can act as the user of any tenant"})
	}
	if !server.NodemapOn {
		return out
	}
	for _, r := range nodemaps {
		nm, _ := model.Map(r, "spec")["nodemap"].(model.LustreNodemap)
		if !lustreApplies(c, nm) {
			continue
		}
		yes := func(b *bool) bool { return b != nil && *b }
		no := func(b *bool) bool { return b != nil && !*b }
		var ids, why string
		switch {
		case yes(nm.Trusted):
			ids, why = "user and group IDs", "trusted=1"
		case no(nm.MapsUID) && no(nm.MapsGID):
			ids, why = "user and group IDs", "map_mode maps neither"
		case no(nm.MapsUID):
			ids, why = "user IDs", "map_mode leaves user IDs out"
		case no(nm.MapsGID):
			ids, why = "group IDs", "map_mode leaves group IDs out"
		case nm.Trusted == nil || nm.MapsUID == nil || nm.MapsGID == nil:
			if lustreOpen(c, nm, "trust in client IDs") {
				c.sc.wrongType("nodemap %s: trusted_nodemap or map_mode was not read, so it is not known whether client IDs are trusted", nm.Name)
			}
			continue
		default:
			continue
		}
		if !lustreOpen(c, nm, "trust in client IDs") {
			continue
		}
		out = append(out, hit{res: r, key: "ids " + strings.Fields(ids)[0] + " " + lustreRanges(nm), message: fmt.Sprintf(
			"Lustre takes the %s that %s sends (%s), and there is no fileset that keeps it to one folder, so root there can act as another tenant",
			ids, lustreWho(nm), why)})
	}
	return out
}
