// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"

	"gopkg.in/yaml.v3"
)

// FabricPort is one port of tenants.yaml.
type FabricPort struct {
	Tenant string // "" for infrastructure
	GUID   uint64
	Table  string // the saved P_Key table of the port, optional
}

// Tenants says whose each port is.
type Tenants struct{ Ports []FabricPort }

const fabricMaxPorts = 10000

type tenantsFile struct {
	Tenants        map[string][]tenantsEntry `yaml:"tenants"`
	Infrastructure []tenantsEntry            `yaml:"infrastructure"`
}

type tenantsEntry struct {
	GUID  string `yaml:"guid"`
	Pkeys string `yaml:"pkeys"`
}

// ParseTenants reads tenants.yaml. Errors do not quote the file: the wrong
// one, with keys in it, may have been saved under this name.
func ParseTenants(data []byte) (*Tenants, error) {
	var f tenantsFile
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, errors.New("tenants.yaml is not in the expected format")
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, errors.New("tenants.yaml holds more than one document")
	}
	if len(f.Tenants) == 0 {
		return nil, errors.New("tenants.yaml lists no tenant")
	}
	names := make([]string, 0, len(f.Tenants))
	for name := range f.Tenants {
		if name == "" {
			return nil, errors.New("tenants.yaml has a tenant without a name")
		}
		names = append(names, name)
	}
	sort.Strings(names)
	t := &Tenants{}
	seen := map[uint64]bool{}
	tables := map[string]bool{}
	add := func(tenant string, entries []tenantsEntry) error {
		for _, e := range entries {
			guid, err := strconv.ParseUint(e.GUID, 0, 64)
			switch {
			case err != nil || guid == 0:
				return errors.New("tenants.yaml has a port without a valid guid")
			case seen[guid]:
				return fmt.Errorf("tenants.yaml lists port 0x%016x twice", guid)
			case e.Pkeys != "" && (!isTableName(e.Pkeys) || tables[e.Pkeys]):
				return fmt.Errorf("tenants.yaml: pkeys of port 0x%016x must name its own %s<label>%s file", guid, fabricTablePrefix, fabricTableSuffix)
			case len(t.Ports) >= fabricMaxPorts:
				return fmt.Errorf("tenants.yaml lists more than %d ports", fabricMaxPorts)
			}
			seen[guid] = true
			tables[e.Pkeys] = e.Pkeys != ""
			t.Ports = append(t.Ports, FabricPort{Tenant: tenant, GUID: guid, Table: e.Pkeys})
		}
		return nil
	}
	for _, name := range names {
		if err := add(name, f.Tenants[name]); err != nil {
			return nil, err
		}
	}
	if err := add("", f.Infrastructure); err != nil {
		return nil, err
	}
	return t, nil
}
