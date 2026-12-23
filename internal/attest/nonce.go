// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package attest

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"
)

// NonceSize is what an NVIDIA GPU takes. An SEV-SNP report has room for 64
// bytes of caller data: the nonce, then zeros.
const (
	NonceSize      = 32
	ReportDataSize = 64
	maxNonceFile   = 4096
)

// Nonce is a challenge and the time it was issued.
type Nonce struct {
	Value  [NonceSize]byte
	Issued time.Time
}

type nonceFile struct {
	Version int    `json:"version"`
	Nonce   string `json:"nonce"`
	Issued  string `json:"issued"`
}

// NewNonce writes a fresh nonce to path and, when reportData is not empty, the
// 64 bytes to hand to an SEV-SNP report request. Neither file may exist.
func NewNonce(path, reportData string, now time.Time) (Nonce, error) {
	n := Nonce{Issued: now.UTC().Truncate(time.Second)}
	if _, err := rand.Read(n.Value[:]); err != nil {
		return Nonce{}, fmt.Errorf("reading random bytes: %w", err)
	}
	data, err := json.MarshalIndent(nonceFile{Version: 1, Nonce: hex.EncodeToString(n.Value[:]), Issued: n.Issued.Format(time.RFC3339)}, "", "  ")
	if err != nil {
		return Nonce{}, err
	}
	if err := writeNew(path, append(data, '\n')); err != nil {
		return Nonce{}, err
	}
	if reportData == "" {
		return n, nil
	}
	block := n.reportData()
	if err := writeNew(reportData, block[:]); err != nil {
		return Nonce{}, errors.Join(err, os.Remove(path))
	}
	return n, nil
}

func (n Nonce) reportData() (out [ReportDataSize]byte) {
	copy(out[:], n.Value[:])
	return out
}

// writeNew creates a file and never replaces one.
func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Close())
}

// LoadNonce reads what NewNonce wrote.
func LoadNonce(path string) (Nonce, error) { return loadNonce(path, nil) }

func loadNonce(path string, seen *[]File) (Nonce, error) {
	data, err := readFile(path, maxNonceFile)
	if err != nil {
		return Nonce{}, fmt.Errorf("nonce file: %w", err)
	}
	record(seen, "nonce", path, data)
	doc, err := parseObject(data)
	if err != nil {
		return Nonce{}, fmt.Errorf("nonce file: %w", err)
	}
	version, _ := doc["version"].(json.Number)
	text, _ := doc["nonce"].(string)
	issued, _ := doc["issued"].(string)
	var n Nonce
	raw, err := hex.DecodeString(text)
	if version != "1" || len(doc) != 3 || err != nil || len(raw) != NonceSize {
		return Nonce{}, errors.New("nonce file: not a version 1 nonce file")
	}
	copy(n.Value[:], raw)
	if n.Value == [NonceSize]byte{} {
		return Nonce{}, errors.New("nonce file: the nonce is all zeros, which attest nonce never writes")
	}
	if n.Issued, err = time.Parse(time.RFC3339, issued); err != nil {
		return Nonce{}, errors.New("nonce file: the issue time cannot be read")
	}
	return n, nil
}
