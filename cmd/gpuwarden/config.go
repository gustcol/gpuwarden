// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

// scanConfig is the content of a --config file. Every field is optional.
type scanConfig struct {
	// PlatformNamespaces are namespaces that are platform components, not tenants.
	PlatformNamespaces []string `yaml:"platformNamespaces"`
	// PlatformSubjects are users and groups of the platform, as
	// --platform-subjects.
	PlatformSubjects []string `yaml:"platformSubjects"`
	// SlurmNamespaces hold a Slurm cluster and no Kubernetes tenant.
	SlurmNamespaces []string `yaml:"slurmNamespaces"`
	// TenantNamespaces, when set, are the only namespaces that count as
	// tenants. Names or path.Match globs ("team-*").
	TenantNamespaces []string `yaml:"tenantNamespaces"`
	// TenantLabel is a namespace label key that names the tenant, and
	// TenantMap a tenant map file, as --tenant-label and --tenant-map. A
	// relative file name starts at the folder of the config file.
	TenantLabel string `yaml:"tenantLabel"`
	TenantMap   string `yaml:"tenantMap"`
	// GPUDrivers are DRA driver names (for example gpu.nvidia.com).
	GPUDrivers []string `yaml:"gpuDrivers"`
	// ConfidentialNamespaces claim confidential computing for namespaces:
	// names or path.Match globs.
	ConfidentialNamespaces []string `yaml:"confidentialNamespaces"`
	// ConfidentialHandlers are RuntimeClass handlers that count as
	// confidential next to the built-in ones.
	ConfidentialHandlers []string `yaml:"confidentialHandlers"`
	// OrdinaryHandlers are RuntimeClass handlers that are not confidential,
	// by exact name, so they do not leave a claim in doubt.
	OrdinaryHandlers []string `yaml:"ordinaryHandlers"`
	// FailOn is the lowest severity that makes the exit code 1.
	FailOn string `yaml:"failOn"`
}

// parseScanConfig decodes strictly: unknown keys and duplicate keys are errors.
func parseScanConfig(data []byte) (scanConfig, error) {
	var c scanConfig
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		return scanConfig{}, err
	}
	c.FailOn = strings.ToLower(strings.TrimSpace(c.FailOn))
	if c.FailOn != "" && rules.SeverityRank(c.FailOn) == 0 {
		return scanConfig{}, fmt.Errorf("failOn: unknown severity %q (low, medium, high, critical)", c.FailOn)
	}
	if c.TenantLabel != "" && !rules.ValidLabelKey(c.TenantLabel) {
		return scanConfig{}, fmt.Errorf("tenantLabel: %q is not a label key", c.TenantLabel)
	}
	for _, p := range c.TenantNamespaces {
		if _, err := path.Match(p, ""); err != nil {
			return scanConfig{}, fmt.Errorf("tenantNamespaces: bad pattern %q: %w", p, err)
		}
	}
	for _, p := range c.ConfidentialNamespaces {
		if _, err := path.Match(p, ""); err != nil {
			return scanConfig{}, fmt.Errorf("confidentialNamespaces: bad pattern %q: %w", p, err)
		}
	}
	for _, lists := range [][]string{c.PlatformNamespaces, c.TenantNamespaces, c.GPUDrivers,
		c.ConfidentialNamespaces, c.ConfidentialHandlers, c.OrdinaryHandlers, c.SlurmNamespaces} {
		for _, v := range lists {
			if strings.TrimSpace(v) == "" {
				return scanConfig{}, errors.New("empty entry in a list")
			}
		}
	}
	for _, s := range c.PlatformSubjects {
		if err := rules.ValidPlatformSubject(s); err != nil {
			return scanConfig{}, fmt.Errorf("platformSubjects: %w", err)
		}
	}
	for _, h := range c.OrdinaryHandlers {
		switch {
		case strings.ContainsAny(h, "*?[\\"):
			return scanConfig{}, fmt.Errorf("ordinaryHandlers: %q: names are exact, patterns are not allowed", h)
		case rules.ConfidentialByName(h):
			return scanConfig{}, fmt.Errorf("ordinaryHandlers: %q is a confidential or development handler", h)
		case slices.Contains(c.ConfidentialHandlers, h):
			return scanConfig{}, fmt.Errorf("ordinaryHandlers: %q is also in confidentialHandlers", h)
		}
	}
	return c, nil
}

func loadScanConfig(file string) (scanConfig, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return scanConfig{}, err
	}
	c, err := parseScanConfig(data)
	if err != nil {
		return scanConfig{}, fmt.Errorf("%s: %w", file, err)
	}
	if c.TenantMap != "" && !filepath.IsAbs(c.TenantMap) {
		c.TenantMap = filepath.Join(filepath.Dir(file), c.TenantMap)
	}
	return c, nil
}

// profiles are presets of platformNamespaces. Namespaces that every cluster
// treats as system (kube-system, openshift-* on OpenShift) are already skipped
// and are not repeated here.
//
// TODO: the nebius-mk8s and soperator lists are placeholders. Fill them from
// the first lab scan of each platform. k3s ships everything in kube-system, so
// its preset is empty on purpose; the profile still validates the name.
var profiles = map[string][]string{
	"nebius-mk8s": {},
	"soperator":   {"soperator-system"},
	"openshift":   {"cert-manager"},
	"k3s":         {},
}

func profileNames() string {
	names := make([]string, 0, len(profiles))
	for n := range profiles {
		names = append(names, n)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

// effectiveConfig combines profile, file and flags. Namespace lists are a
// union; for failOn the flag wins over the file, which wins over the default.
type effectiveConfig struct {
	OrdinaryHandlers       []string
	ConfidentialNamespaces []string
	ConfidentialHandlers   []string
	Profile                string
	PlatformNamespaces     []string
	PlatformSubjects       []string
	SlurmNamespaces        []string
	TenantNamespaces       []string
	TenantLabel            string
	TenantMapFile          string
	GPUDrivers             []string
	FailOn                 string
}

func mergeConfig(profile string, file scanConfig, flagPlatformNS []string, flagFailOn string, flagFailOnSet bool) (effectiveConfig, error) {
	var e effectiveConfig
	if profile != "" {
		p, ok := profiles[profile]
		if !ok {
			return e, fmt.Errorf("unknown profile %q (%s)", profile, profileNames())
		}
		e.Profile = profile
		e.PlatformNamespaces = append(e.PlatformNamespaces, p...)
	}
	e.PlatformNamespaces = uniqueSorted(append(append(e.PlatformNamespaces, file.PlatformNamespaces...), flagPlatformNS...))
	e.PlatformSubjects = uniqueSorted(file.PlatformSubjects)
	e.SlurmNamespaces = uniqueSorted(file.SlurmNamespaces)
	e.TenantNamespaces = uniqueSorted(file.TenantNamespaces)
	e.TenantLabel, e.TenantMapFile = file.TenantLabel, file.TenantMap
	e.GPUDrivers = uniqueSorted(file.GPUDrivers)
	e.ConfidentialNamespaces = uniqueSorted(file.ConfidentialNamespaces)
	e.ConfidentialHandlers = uniqueSorted(file.ConfidentialHandlers)
	e.OrdinaryHandlers = uniqueSorted(file.OrdinaryHandlers)
	switch {
	case flagFailOnSet:
		e.FailOn = flagFailOn
	case file.FailOn != "":
		e.FailOn = file.FailOn
	default:
		e.FailOn = flagFailOn // the flag default
	}
	return e, nil
}

func uniqueSorted(in []string) []string {
	return nameList(in).list()
}
