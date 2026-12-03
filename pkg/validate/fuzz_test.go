// Copyright 2026 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package validate

import (
	"os"
	"path/filepath"
	"testing"
)

// FuzzBytes runs the validator over arbitrary input. It is meant for
// untrusted documents, so it should report findings rather than panic.
func FuzzBytes(f *testing.F) {
	for _, dir := range []string{"testdata", filepath.Join("..", "vex", "testdata")} {
		paths, err := filepath.Glob(filepath.Join(dir, "*"))
		if err != nil {
			f.Fatal(err)
		}
		for _, p := range paths {
			if fi, err := os.Stat(p); err != nil || fi.IsDir() {
				continue
			}
			data, err := os.ReadFile(p) //nolint:gosec // test fixtures
			if err != nil {
				f.Fatal(err)
			}
			f.Add(data)
		}
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		res := Bytes(data)
		res.Valid()
		for i := range res.Findings {
			_ = res.Findings[i].String()
		}
	})
}
