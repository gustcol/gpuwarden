// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package model

// Kinds the InfiniBand fabric collector produces, shaped like the Slurm ones.
const (
	KindFabricPartition = "InfiniBandPartition" // one per partition of partitions.conf
	KindFabricPort      = "InfiniBandPort"      // one per port listed in tenants.yaml
	KindFabricTables    = "InfiniBandPortTables"
	KindFabricSM        = "OpenSMConfig"
)

// Inputs of a fabric scan that a rule can be missing. They name what was not
// read, in the skipped rules of a report.
const (
	KindFabricPartitionData = "InfiniBandPartitionData" // nothing to judge membership from
	KindFabricPartitionGaps = "InfiniBandPartitionInput"
	KindFabricSMGaps        = "OpenSMSettings"
)

// NewFabric builds a fabric resource.
func NewFabric(kind, name string, spec map[string]any) Resource {
	return Resource{
		"kind":       kind,
		"apiVersion": "fabric/v1",
		"metadata":   map[string]any{"name": name},
		"spec":       spec,
	}
}
