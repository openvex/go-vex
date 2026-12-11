// Copyright 2026 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package vex

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// addSeeds adds every file in testdata to the fuzz corpus.
func addSeeds(f *testing.F) {
	f.Helper()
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
}

// timestampsInRange reports whether every timestamp in the document falls in
// years 1 to 9999 once converted to UTC. Timestamps are written in RFC 3339,
// which can't represent years outside that range, so documents carrying such
// dates can't round-trip and are left out of that check.
func timestampsInRange(doc *Document) bool {
	ok := func(t *time.Time) bool {
		if t == nil {
			return true
		}
		y := t.UTC().Year()
		return y >= 1 && y <= 9999
	}
	if !ok(doc.Timestamp) || !ok(doc.LastUpdated) {
		return false
	}
	for i := range doc.Statements {
		s := &doc.Statements[i]
		if !ok(s.Timestamp) || !ok(s.LastUpdated) || !ok(s.ActionStatementTimestamp) {
			return false
		}
	}
	return true
}

// FuzzParse feeds arbitrary bytes to Parse and exercises the methods a consumer
// calls on the result. A document that parses must also survive being written
// back out and parsed again.
func FuzzParse(f *testing.F) {
	addSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		doc, err := Parse(data)
		if err != nil {
			return
		}

		_, _ = doc.CanonicalHash() //nolint:errcheck // only checking for panics
		for i := range doc.Statements {
			s := &doc.Statements[i]
			for _, p := range s.Products {
				doc.EffectiveStatement(p.ID, string(s.Vulnerability.Name))
				doc.Matches(string(s.Vulnerability.Name), p.ID, nil)
			}
		}
		doc.ExtractStatements()

		if !timestampsInRange(doc) {
			return
		}
		var buf bytes.Buffer
		if err := doc.ToJSON(&buf); err != nil {
			return
		}
		if _, err := Parse(buf.Bytes()); err != nil {
			t.Fatalf("document written by ToJSON does not parse again: %v\n%s", err, buf.Bytes())
		}
	})
}

// FuzzOpen exercises format detection in Open: the current format, the
// v0.0.1 compatibility parser and the CSAF conversion.
func FuzzOpen(f *testing.F) {
	addSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		path := filepath.Join(t.TempDir(), "doc.json")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		doc, err := Open(path)
		if err != nil {
			return
		}
		_ = doc.ToJSON(io.Discard) //nolint:errcheck // only checking for panics
	})
}
