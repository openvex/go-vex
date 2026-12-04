// Copyright 2026 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package vex

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// canonicalHashFixture returns a document exercising every field that feeds
// CanonicalHash: doc metadata, statement timestamps (present and inherited),
// vulnerability aliases, multiple products with hashes, identifiers and
// subcomponents. The first product carries several hashes and identifiers so
// the fixture also pins the ordering of those two maps, and its subcomponents
// are listed out of order so that the hash pins their ordering too.
func canonicalHashFixture(n int) *Document {
	docTS := time.Date(2024, 3, 1, 12, 0, 0, 0, time.UTC)
	doc := &Document{
		Metadata: Metadata{
			Author:    "Test Author",
			Version:   3,
			Timestamp: &docTS,
		},
	}
	for i := range n {
		s := Statement{
			Vulnerability: Vulnerability{
				ID:      fmt.Sprintf("https://example.com/vulns/%d", i),
				Name:    VulnerabilityID(fmt.Sprintf("CVE-2024-%05d", i)),
				Aliases: []VulnerabilityID{"GHSA-zzzz", "GHSA-aaaa"},
			},
			Status:        StatusNotAffected,
			Justification: ComponentNotPresent,
			Products: []Product{
				{
					Component: Component{
						ID: "pkg:oci/zeta@sha256:beef",
						Hashes: map[Algorithm]Hash{
							SHA256: "beef",
							SHA512: "feed",
							SHA1:   "dead",
							MD5:    "f00d",
						},
						Identifiers: map[IdentifierType]string{
							PURL:  "pkg:oci/zeta@sha256:beef",
							CPE22: "cpe:/a:example:zeta:1.0",
							CPE23: "cpe:2.3:a:example:zeta:1.0:*:*:*:*:*:*:*",
						},
					},
					Subcomponents: []Subcomponent{
						{Component: Component{ID: "pkg:apk/wolfi/libz@1.3"}},
						{Component: Component{ID: "pkg:apk/wolfi/liba@1.0"}},
					},
				},
				{Component: Component{ID: "pkg:oci/alpha@sha256:cafe"}},
			},
		}
		// Give every other statement its own timestamp; the rest inherit
		// the document's.
		if i%2 == 0 {
			ts := docTS.Add(time.Duration(i) * time.Hour)
			s.Timestamp = &ts
		}
		doc.Statements = append(doc.Statements, s)
	}
	return doc
}

func TestCanonicalHashFixture(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		n    int
		want string
	}{
		{"empty", 0, "2ceca891f56cc74b5c8b10e59d0cb0eec2863c14bd6d3dc1e8d5257c8892a44c"},
		{"one", 1, "daf57b306f5d6e89b1da8c953f29d48cb600a66514931da4213832fbde8c51aa"},
		{"many", 7, "650f9773dc113fea55189fb859db9733a65c14583d8f3c3de51055259e27b0b3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			doc := canonicalHashFixture(tc.n)
			got, err := doc.CanonicalHash()
			require.NoError(t, err)
			require.Equal(t, tc.want, got)

			// Hashing again must be stable. Repeat enough times that a
			// map walked in its native order would show up: the component
			// in the fixture has 4 hashes and 3 identifiers, so there are
			// 144 orderings to fall into.
			for range 100 {
				again, err := doc.CanonicalHash()
				require.NoError(t, err)
				require.Equal(t, got, again)
			}
		})
	}

	t.Run("no timestamp", func(t *testing.T) {
		t.Parallel()
		doc := canonicalHashFixture(1)
		doc.Timestamp = nil
		_, err := doc.CanonicalHash()
		require.Error(t, err)
	})

	t.Run("metadata changes alter hash", func(t *testing.T) {
		t.Parallel()
		base, err := canonicalHashFixture(2).CanonicalHash()
		require.NoError(t, err)

		doc := canonicalHashFixture(2)
		doc.Version++
		got, err := doc.CanonicalHash()
		require.NoError(t, err)
		require.NotEqual(t, base, got)

		doc = canonicalHashFixture(2)
		doc.Statements[0].Status = StatusAffected
		got, err = doc.CanonicalHash()
		require.NoError(t, err)
		require.NotEqual(t, base, got)
	})
}

func BenchmarkCanonicalHash(b *testing.B) {
	for _, n := range []int{100, 1000, 5000} {
		doc := canonicalHashFixture(n)
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := doc.CanonicalHash(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// A product's subcomponents name the parts of it that the statement is about,
// so the list is a set and the order it is written in carries no meaning.
// Reordering the products of a statement already leaves the hash alone; the
// subcomponents of a product should behave the same way.
func TestCanonicalHashComponentListOrder(t *testing.T) {
	t.Parallel()

	hashOf := func(t *testing.T, prepare func(*Document)) string {
		t.Helper()
		doc := canonicalHashFixture(3)
		prepare(doc)
		got, err := doc.CanonicalHash()
		require.NoError(t, err)
		return got
	}

	base := hashOf(t, func(*Document) {})

	t.Run("products reordered", func(t *testing.T) {
		t.Parallel()
		got := hashOf(t, func(doc *Document) {
			for i := range doc.Statements {
				slices.Reverse(doc.Statements[i].Products)
			}
		})
		require.Equal(t, base, got)
	})

	t.Run("subcomponents reordered", func(t *testing.T) {
		t.Parallel()
		got := hashOf(t, func(doc *Document) {
			for i := range doc.Statements {
				for j := range doc.Statements[i].Products {
					slices.Reverse(doc.Statements[i].Products[j].Subcomponents)
				}
			}
		})
		require.Equal(t, base, got)
	})

	t.Run("a different subcomponent still changes the hash", func(t *testing.T) {
		t.Parallel()
		got := hashOf(t, func(doc *Document) {
			doc.Statements[0].Products[0].Subcomponents[0].ID = "pkg:apk/wolfi/libother@2.0"
		})
		require.NotEqual(t, base, got)
	})

	t.Run("moving a subcomponent to another product changes the hash", func(t *testing.T) {
		t.Parallel()
		got := hashOf(t, func(doc *Document) {
			for i := range doc.Statements {
				products := doc.Statements[i].Products
				moved := products[0].Subcomponents[0]
				products[0].Subcomponents = products[0].Subcomponents[1:]
				products[1].Subcomponents = append(products[1].Subcomponents, moved)
			}
		})
		require.NotEqual(t, base, got)
	})
}
