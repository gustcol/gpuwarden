// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Command sitegen copies the rule catalogue, docs/features.json and
// docs/roadmap.json into the pages under site/ and the number of rules into README.md, so that neither
// disagrees with the repository.
//
//	go run ./tools/sitegen          # update site/
//	go run ./tools/sitegen -check   # exit 1 when site/ is out of date
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

type roadmap struct {
	Updated string  `json:"updated"`
	Phases  []phase `json:"phases"`
}

type phase struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Goal  string `json:"goal"`
	Items []item `json:"items"`
}

type item struct {
	ID        string   `json:"id"`
	Title     string   `json:"title"`
	Summary   string   `json:"summary"`
	Status    string   `json:"status"`
	Scenarios []string `json:"scenarios"`
	Needs     []string `json:"needs"`
	DoneWhen  string   `json:"done_when"`
}

var statuses = []string{"done", "active", "next", "later", "blocked"}

func parseRoadmap(data []byte) (roadmap, error) {
	var r roadmap
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return r, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return r, errors.New("extra data after the roadmap object")
	}
	if r.Updated == "" || len(r.Phases) == 0 {
		return r, errors.New("roadmap needs an updated date and at least one phase")
	}
	seen := map[string]bool{}
	for _, p := range r.Phases {
		if p.ID == "" || p.Title == "" || len(p.Items) == 0 {
			return r, fmt.Errorf("phase %q needs an id, a title and items", p.ID)
		}
		for _, it := range p.Items {
			if it.ID == "" || it.Title == "" || it.DoneWhen == "" {
				return r, fmt.Errorf("item %q in phase %q needs an id, a title and done_when", it.ID, p.ID)
			}
			if seen[it.ID] {
				return r, fmt.Errorf("item id %q is used twice", it.ID)
			}
			seen[it.ID] = true
			if !slices.Contains(statuses, it.Status) {
				return r, fmt.Errorf("item %q has unknown status %q", it.ID, it.Status)
			}
		}
	}
	return r, nil
}

// ruleSet is one catalogue of the scan.
type ruleSet struct {
	platform string // for rules that do not name one
	title    string // heading on the features page, "" to sort by topic
	rules    []rules.Rule
}

// ruleSets returns every catalogue of the scan.
func ruleSets() ([]ruleSet, error) {
	var out []ruleSet
	for _, s := range []struct {
		platform, title string
		load            func() ([]rules.Rule, error)
	}{
		{"both", "", rules.Default},
		// Kubernetes and OpenShift rules that a scan adds for a Slurm cluster.
		{"both", "Slurm on Kubernetes", rules.DefaultSlurmKeys},
		{"slurm", "Slurm", rules.DefaultSlurm},
		{"fabric", "InfiniBand", rules.DefaultFabric},
		{"fabric", "InfiniBand", rules.DefaultUFM},
		{"nfs", "NFS exports", rules.DefaultNFS},
		{"lustre", "Lustre", rules.DefaultLustre},
		{"nvlink", "NVLink partitions", rules.DefaultNVLink},
		{"kvm", "KVM hosts", rules.DefaultKVM},
		{"bluefield", "BlueField cards", rules.DefaultBlueField},
	} {
		rs, err := s.load()
		if err != nil {
			return nil, err
		}
		out = append(out, ruleSet{s.platform, s.title, rs})
	}
	return out, nil
}

// ruleRows returns id, severity, platform and title for every built-in rule.
func ruleRows() ([][4]string, error) {
	sets, err := ruleSets()
	if err != nil {
		return nil, err
	}
	var rows [][4]string
	listed := map[string]bool{} // rules that share an id are listed once
	for _, set := range sets {
		for _, r := range set.rules {
			if listed[r.ID] {
				continue
			}
			listed[r.ID] = true
			platform := set.platform
			if len(r.Platforms) == 1 {
				platform = r.Platforms[0]
			}
			rows = append(rows, [4]string{r.ID, r.Severity, platform, r.Title})
		}
	}
	return rows, nil
}

// descriptionCount is the number of rules in a description of the page.
var descriptionCount = regexp.MustCompile(`(<meta (?:name="description"|property="og:description") content="[^"]*?)\d+( rules for )`)

// ruleCount writes the number of rules into both descriptions of the page.
func ruleCount(page []byte, n int) ([]byte, error) {
	if found := len(descriptionCount.FindAll(page, -1)); found != 2 {
		return nil, fmt.Errorf("page needs two descriptions with a number of rules, has %d", found)
	}
	return descriptionCount.ReplaceAll(page, []byte("${1}"+strconv.Itoa(n)+"${2}")), nil
}

// readmeCount is the number of rules in the badge and the text of README.md.
var readmeCount = regexp.MustCompile(`(badge/rules-|alt="|settings against )\d+(-| rules)`)

// readmeRules writes the number of rules into README.md.
func readmeRules(readme []byte, n int) ([]byte, error) {
	if found := len(readmeCount.FindAll(readme, -1)); found != 3 {
		return nil, fmt.Errorf("needs the number of rules twice in the badge and once in the text, has %d", found)
	}
	return readmeCount.ReplaceAll(readme, []byte("${1}"+strconv.Itoa(n)+"${2}")), nil
}

// inject replaces what is between /*name*/ and /*end name*/ with value as
// JSON. json.Marshal escapes <, > and &, so text cannot close the script tag.
func inject(page []byte, name string, value any) ([]byte, error) {
	start, end := []byte("/*"+name+"*/"), []byte("/*end "+name+"*/")
	if bytes.Count(page, start) != 1 || bytes.Count(page, end) != 1 {
		return nil, fmt.Errorf("page needs exactly one %s ... %s pair", start, end)
	}
	i, j := bytes.Index(page, start)+len(start), bytes.Index(page, end)
	if j < i {
		return nil, fmt.Errorf("%s comes before %s", end, start)
	}
	data, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return slices.Concat(page[:i], data, page[j:]), nil
}

func run(root string, check bool) error {
	raw, err := os.ReadFile(filepath.Join(root, "docs", "roadmap.json"))
	if err != nil {
		return err
	}
	plan, err := parseRoadmap(raw)
	if err != nil {
		return fmt.Errorf("docs/roadmap.json: %w", err)
	}
	rows, err := ruleRows()
	if err != nil {
		return err
	}
	raw, err = os.ReadFile(filepath.Join(root, "docs", "features.json"))
	if err != nil {
		return err
	}
	list, err := parseFeatures(raw)
	if err != nil {
		return fmt.Errorf("docs/features.json: %w", err)
	}
	sets, err := ruleSets()
	if err != nil {
		return err
	}
	groups, err := ruleGroups(sets)
	if err != nil {
		return err
	}
	for _, p := range []struct {
		file string
		fill func([]byte) ([]byte, error)
	}{
		{"index.html", func(page []byte) ([]byte, error) {
			page, err := inject(page, "rules", rows)
			if err != nil {
				return nil, err
			}
			return ruleCount(page, len(rows))
		}},
		{"roadmap.html", func(page []byte) ([]byte, error) { return inject(page, "roadmap", plan) }},
		{"features.html", func(page []byte) ([]byte, error) { return featuresPage(page, list, plan, groups, len(rows)) }},
	} {
		path := filepath.Join(root, "site", p.file)
		old, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		page, err := p.fill(old)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if bytes.Equal(old, page) {
			continue
		}
		if check {
			return fmt.Errorf("%s is out of date, run: go run ./tools/sitegen", path)
		}
		if err := os.WriteFile(path, page, 0o644); err != nil {
			return err
		}
	}
	path := filepath.Join(root, "README.md")
	old, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	readme, err := readmeRules(old, len(rows))
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if bytes.Equal(old, readme) {
		return nil
	}
	if check {
		return fmt.Errorf("%s has the wrong number of rules, run: go run ./tools/sitegen", path)
	}
	return os.WriteFile(path, readme, 0o644)
}

func main() {
	check := flag.Bool("check", false, "only report whether site/ is up to date")
	root := flag.String("root", ".", "repository root")
	flag.Parse()
	if err := run(*root, *check); err != nil {
		fmt.Fprintln(os.Stderr, "sitegen:", err)
		os.Exit(1)
	}
}
