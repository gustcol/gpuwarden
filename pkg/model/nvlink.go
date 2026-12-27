// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package model

// Resource kinds of an NVLink partition scan (gpuwarden scan --nvlink-dir).
// The last two name what was not read, in the skipped rules of a report.
const (
	KindNVLinkPartition = "NVLinkPartition" // one per partition with a saved member list

	KindNVLinkData = "NVLinkPartitionData" // no partition could be judged
	KindNVLinkGaps = "NVLinkPartitionInput"
)

// NVLinkMember is a GPU of a partition and one tenant tenants.yaml gives it to.
type NVLinkMember struct {
	Tenant   string // as written in tenants.yaml
	Label    string // the tenant name, fit to print
	Location string // chassis.slot.host.gpu
	UUID     uint64 // the GPU UID in decimal, 0 when it was not read
}
