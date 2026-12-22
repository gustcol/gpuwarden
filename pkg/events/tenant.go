// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package events

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"

	"gopkg.in/yaml.v3"
)

// platformTenant is the tenant of the namespaces listed under platform.
const platformTenant = "platform"

const maxTenantMapBytes = 1 << 20

// TenantMap says which tenant a namespace or Slurm account belongs to.
type TenantMap struct {
	Namespaces map[string]string `yaml:"namespaces"` // namespace to tenant
	Accounts   map[string]string `yaml:"accounts"`   // Slurm account to tenant
	Platform   []string          `yaml:"platform"`   // namespaces that are platform services, tenant "platform"
}

// LoadTenantMap reads a YAML tenant map. Unknown keys, empty names and a
// namespace listed both under namespaces and platform are errors.
func LoadTenantMap(path string) (TenantMap, error) {
	var m TenantMap
	fail := func(err error) (TenantMap, error) {
		return TenantMap{}, fmt.Errorf("tenant map %s: %w", path, err)
	}
	// Check the type before opening: opening a named pipe would block.
	fi, err := os.Stat(path)
	if err != nil {
		return fail(err)
	}
	if !fi.Mode().IsRegular() {
		return fail(errors.New("not a regular file"))
	}
	f, err := os.Open(path)
	if err != nil {
		return fail(err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxTenantMapBytes+1))
	if err != nil {
		return fail(err)
	}
	if len(data) > maxTenantMapBytes {
		return fail(fmt.Errorf("larger than %d bytes", maxTenantMapBytes))
	}

	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&m); err != nil && !errors.Is(err, io.EOF) { // EOF: empty file
		return fail(err)
	}
	var more any
	if err := dec.Decode(&more); !errors.Is(err, io.EOF) {
		return fail(errors.New("more than one YAML document"))
	}
	for _, names := range []map[string]string{m.Namespaces, m.Accounts} {
		for name, tenant := range names {
			if name == "" || tenant == "" {
				return fail(fmt.Errorf("empty name or tenant in the entry %q: %q", name, tenant))
			}
		}
	}
	if slices.Contains(m.Platform, "") {
		return fail(errors.New("empty name under platform"))
	}
	for _, ns := range m.Platform {
		if _, ok := m.Namespaces[ns]; ok {
			return fail(fmt.Errorf("namespace %q is listed under namespaces and platform", ns))
		}
	}
	return m, nil
}

func (m TenantMap) namespaceTenant(ns string) string {
	if ns == "" {
		return ""
	}
	if slices.Contains(m.Platform, ns) {
		return platformTenant
	}
	return m.Namespaces[ns]
}

// Apply sets Tenant and Flow.PeerTenant when they are empty. The namespace
// decides first, then the account.
func (m TenantMap) Apply(e *Event) {
	if e.Tenant == "" {
		e.Tenant = m.namespaceTenant(e.Namespace)
	}
	if e.Tenant == "" && e.Account != "" {
		e.Tenant = m.Accounts[e.Account]
	}
	if e.Flow != nil && e.Flow.PeerTenant == "" {
		e.Flow.PeerTenant = m.namespaceTenant(e.Flow.PeerNamespace)
	}
}
