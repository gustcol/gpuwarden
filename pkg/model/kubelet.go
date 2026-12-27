// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package model

// KubeletPull is what a saved kubelet configuration says about who may use an
// image that is already on the node. No other setting of the file is kept.
type KubeletPull struct {
	// Policy is imagePullCredentialsVerificationPolicy, "" when it is not set.
	Policy string
	// Gates are the feature gates that decide whether the kubelet checks at all.
	Gates map[string]bool
	// FromFile says that this is the node's config.yaml, which does not show
	// kubelet flags or the files of --config-dir, and not what configz answers.
	FromFile bool
	// Bad says that the file of this node could not be used.
	Bad bool
}

// KubeletConfigs are the saved configurations, by node name.
type KubeletConfigs struct {
	Nodes map[string]KubeletPull
	// Problems say why a file, or a part of the folder, was not used.
	Problems []string
}
