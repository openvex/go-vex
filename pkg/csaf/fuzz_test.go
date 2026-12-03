// Copyright 2026 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package csaf

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// FuzzDecode decodes arbitrary JSON the way Open does and walks the product
// tree with the lookup helpers.
func FuzzDecode(f *testing.F) {
	paths, err := filepath.Glob(filepath.Join("testdata", "*"))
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
	f.Fuzz(func(t *testing.T, data []byte) {
		doc := &Document{}
		if err := json.Unmarshal(data, doc); err != nil {
			return
		}
		doc.FirstProductName()
		doc.ProductTree.FindFirstProductName()
		for _, p := range doc.ListProducts() {
			for k, v := range p.IdentificationHelper {
				doc.ProductTree.FindProductIdentifier(k, v)
			}
		}
	})
}
