// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"os"
	"path/filepath"
	"testing"
)

func FuzzSlurmSSH(f *testing.F) {
	f.Add("UsePAM yes\nInclude /etc/ssh/sshd_config.d/*.conf\nMatch User a\n", "account [success=1 default=ignore] pam_x.so a=b\n@include sshd\naccount substack sshd\n", "-:ALL:ALL\n")
	f.Add("=\n\"", "account [ \\\n", ":")
	f.Fuzz(func(t *testing.T, sshd, pam, access string) {
		dir := t.TempDir()
		_ = os.Mkdir(filepath.Join(dir, SlurmDirPAM), 0o700)
		for name, data := range map[string]string{SlurmFileSSHD: sshd, SlurmDirPAM + "/sshd": pam, SlurmFileAccess: access} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		sshLogin(dir)
	})
}
