// Copyright 2023 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package vex

import (
	"bytes"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestEffectiveStatement(t *testing.T) {
	date1 := time.Date(2023, 4, 17, 20, 34, 58, 0, time.UTC)
	date2 := time.Date(2023, 4, 18, 20, 34, 58, 0, time.UTC)
	for caseName, tc := range map[string]struct {
		vexDoc         *Document
		vulnID         string
		product        string
		shouldNil      bool
		expectedDate   *time.Time
		expectedStatus Status
	}{
		"Newest statement wins when an alias puts an older one under a higher name": {
			// SortStatements orders by vulnerability name first, and
			// "GHSA-..." sorts above "CVE-...", so the older not_affected
			// used to be returned for a query on the alias.
			vexDoc: &Document{
				Statements: []Statement{
					{
						Vulnerability: Vulnerability{
							Name:    "GHSA-aaaa-bbbb-cccc",
							Aliases: []VulnerabilityID{"CVE-2014-123456"},
						},
						Timestamp: &date1,
						Products:  []Product{{Component: Component{ID: "pkg:deb/pkg@1.0"}}},
						Status:    StatusNotAffected,
					},
					{
						Vulnerability: Vulnerability{Name: "CVE-2014-123456"},
						Timestamp:     &date2,
						Products:      []Product{{Component: Component{ID: "pkg:deb/pkg@1.0"}}},
						Status:        StatusAffected,
					},
				},
			},
			vulnID:         "CVE-2014-123456",
			product:        "pkg:deb/pkg@1.0",
			shouldNil:      false,
			expectedDate:   &date2,
			expectedStatus: StatusAffected,
		},
		"Single statement": {
			vexDoc: &Document{
				Statements: []Statement{
					{
						Vulnerability: Vulnerability{Name: "CVE-2014-123456"},
						Timestamp:     &date1,
						Products:      []Product{{Component: Component{ID: "pkg:deb/pkg@1.0"}}},
						Status:        StatusNotAffected,
					},
				},
			},
			vulnID:         "CVE-2014-123456",
			product:        "pkg:deb/pkg@1.0",
			shouldNil:      false,
			expectedDate:   &date1,
			expectedStatus: StatusNotAffected,
		},
		"Two consecutive statemente": {
			vexDoc: &Document{
				Statements: []Statement{
					{
						Vulnerability: Vulnerability{Name: "CVE-2014-123456"},
						Timestamp:     &date1,
						Products:      []Product{{Component: Component{ID: "pkg:deb/pkg@1.0"}}},
						Status:        StatusUnderInvestigation,
					},
					{
						Vulnerability: Vulnerability{Name: "CVE-2014-123456"},
						Timestamp:     &date2,
						Products:      []Product{{Component: Component{ID: "pkg:deb/pkg@1.0"}}},
						Status:        StatusNotAffected,
					},
				},
			},
			vulnID:         "CVE-2014-123456",
			product:        "pkg:deb/pkg@1.0",
			shouldNil:      false,
			expectedDate:   &date2,
			expectedStatus: StatusNotAffected,
		},
		"Different products": {
			vexDoc: &Document{
				Statements: []Statement{
					{
						Vulnerability: Vulnerability{Name: "CVE-2014-123456"},
						Timestamp:     &date1,
						Products:      []Product{{Component: Component{ID: "pkg:deb/pkg@1.0"}}},
						Status:        StatusUnderInvestigation,
					},
					{
						Vulnerability: Vulnerability{Name: "CVE-2014-123456"},
						Timestamp:     &date2,
						Products:      []Product{{Component: Component{ID: "pkg:deb/pkg@2.0"}}},
						Status:        StatusNotAffected,
					},
				},
			},
			vulnID:         "CVE-2014-123456",
			product:        "pkg:deb/pkg@1.0",
			shouldNil:      false,
			expectedDate:   &date1,
			expectedStatus: StatusUnderInvestigation,
		},
		"Vulnerability aliases": {
			vexDoc: &Document{
				Statements: []Statement{
					{
						Vulnerability: Vulnerability{
							Name:    "CVE-2014-123456",
							Aliases: []VulnerabilityID{"ghsa-92xj-mqp7-vmcj"},
						},
						Timestamp: &date1,
						Products:  []Product{{Component: Component{ID: "pkg:deb/pkg@1.0"}}},
						Status:    StatusUnderInvestigation,
					},
					{
						Vulnerability: Vulnerability{ID: "CVE-2014-123456"},
						Timestamp:     &date2,
						Products:      []Product{{Component: Component{ID: "pkg:deb/pkg@2.0"}}},
						Status:        StatusNotAffected,
					},
				},
			},
			vulnID:         "ghsa-92xj-mqp7-vmcj",
			product:        "pkg:deb/pkg@1.0",
			shouldNil:      false,
			expectedDate:   &date1,
			expectedStatus: StatusUnderInvestigation,
		},
	} {
		s := tc.vexDoc.EffectiveStatement(tc.product, tc.vulnID)
		if tc.shouldNil {
			require.Nil(t, s)
		} else {
			require.NotNil(t, s, caseName)
			require.Equal(t, tc.expectedDate, s.Timestamp)
			require.Equal(t, tc.expectedStatus, s.Status)
		}
	}
}

func genTestDoc(t *testing.T) Document {
	ts, err := time.Parse(time.RFC3339, "2022-12-22T16:36:43-05:00")
	require.NoError(t, err)
	return Document{
		Metadata: Metadata{
			Author:     "John Doe",
			AuthorRole: "VEX Writer Extraordinaire",
			Timestamp:  &ts,
			Version:    1,
			Tooling:    "OpenVEX",
			Supplier:   "Chainguard Inc",
		},
		Statements: []Statement{
			{
				Vulnerability: Vulnerability{
					Name: "CVE-1234-5678",
					Aliases: []VulnerabilityID{
						VulnerabilityID("some vulnerability alias"),
					},
				},
				Products: []Product{
					{
						Component: Component{
							ID: "pkg:oci/example@sha256:47fed8868b46b060efb8699dc40e981a0c785650223e03602d8c4493fc75b68c",
						},
						Subcomponents: []Subcomponent{
							{
								Component: Component{
									ID: "pkg:apk/wolfi/bash@1.0.0",
								},
							},
						},
					},
				},
				Status: "under_investigation",
			},
		},
	}
}

func TestCanonicalHash(t *testing.T) {
	// Not a credential
	goldenHash := `8ed99017785c3b43219018c7c50353c031cdaaf1c7efc146c683b0ce57123cf6`

	otherTS, err := time.Parse(time.RFC3339, "2019-01-22T16:36:43-05:00")
	require.NoError(t, err)

	for i, tc := range []struct {
		prepare   func(*Document)
		expected  string
		shouldErr bool
	}{
		// Default Expected
		{func(_ *Document) {}, goldenHash, false},
		// Adding a statement changes the hash
		{
			func(v *Document) {
				v.Statements = append(v.Statements, Statement{
					Vulnerability: Vulnerability{Name: "CVE-2010-543231"},
					Products: []Product{
						{Component: Component{ID: "pkg:apk/wolfi/git@2.0.0"}},
					},
					Status: "affected",
				})
			},
			"cbfbba00d118572164b5b934e3ced71c1b02e171f942abfe66d42775dba703cf",
			false,
		},
		// Changing metadata should not change hash
		{
			func(v *Document) {
				v.AuthorRole = "abc"
				v.ID = "298347" // Mmhh...
				v.Supplier = "Mr Supplier"
				v.Tooling = "Fake Tool 1.0"
			},
			goldenHash,
			false,
		},
		// Changing other statement metadata should not change the hash
		{
			func(v *Document) {
				v.Statements[0].ActionStatement = "Action!"
				v.Statements[0].StatusNotes = "Let's note somthn here"
				v.Statements[0].ImpactStatement = "We evaded this CVE by a hair"
				v.Statements[0].ActionStatementTimestamp = &otherTS
			},
			goldenHash,
			false,
		},
		// Changing products changes the hash
		{
			func(v *Document) {
				v.Statements[0].Products[0].ID = "cool router, bro"
			},
			"010aaeb3d6bf69c486e199a48ec40038ca347d2603142dd48d97937d8477fe37",
			false,
		},
		// Changing document time changes the hash
		{
			func(v *Document) {
				v.Timestamp = &otherTS
			},
			"d585979c1cc06797d2486382b3fd5e95d3a9b416525c95c9fefcef9863a595c8",
			false,
		},
		// Same timestamp in statement as doc should not change the hash
		{
			func(v *Document) {
				v.Statements[0].Timestamp = v.Timestamp
			},
			goldenHash,
			false,
		},
		// Nil document timestamp should return an error
		{
			func(v *Document) {
				v.Timestamp = nil
			},
			"",
			true,
		},
	} {
		doc := genTestDoc(t)
		tc.prepare(&doc)
		hashString, err := doc.CanonicalHash()
		if tc.shouldErr {
			require.Error(t, err)
		} else {
			require.NoError(t, err)
		}
		require.Equal(t, tc.expected, hashString, "Testcase #%d %s", i, doc.Statements[0].Products[0])
	}
}

func TestGenerateCanonicalID(t *testing.T) {
	for _, tc := range []struct {
		prepare    func(*Document)
		expectedID string
	}{
		{
			// Normal generation
			prepare:    func(_ *Document) {},
			expectedID: "https://openvex.dev/docs/public/vex-8ed99017785c3b43219018c7c50353c031cdaaf1c7efc146c683b0ce57123cf6",
		},
		{
			// Existing IDs should not be changed
			prepare:    func(v *Document) { v.ID = "VEX-ID-THAT-ALREADY-EXISTED" },
			expectedID: "VEX-ID-THAT-ALREADY-EXISTED",
		},
	} {
		doc := genTestDoc(t)
		tc.prepare(&doc)
		id, err := doc.GenerateCanonicalID()
		require.NoError(t, err)
		require.Equal(t, tc.expectedID, id)
	}
}

func TestPurlMatches(t *testing.T) {
	for caseName, tc := range map[string]struct {
		p1        string
		p2        string
		mustMatch bool
	}{
		"same purl":         {"pkg:apk/wolfi/curl@8.1.2-r0?arch=x86_64", "pkg:apk/wolfi/curl@8.1.2-r0?arch=x86_64", true},
		"different type":    {"pkg:apk/wolfi/curl@8.1.2-r0?arch=x86_64", "pkg:rpm/wolfi/curl@8.1.2-r0?arch=x86_64", false},
		"different ns":      {"pkg:apk/wolfi/curl@8.1.2-r0?arch=x86_64", "pkg:apk/alpine/curl@8.1.2-r0?arch=x86_64", false},
		"different package": {"pkg:apk/wolfi/curl@8.1.2-r0?arch=x86_64", "pkg:apk/wolfi/bash@8.1.2-r0?arch=x86_64", false},
		"different version": {"pkg:apk/wolfi/curl@8.1.2-r0?arch=x86_64", "pkg:apk/wolfi/bash@8.1.3-r0?arch=x86_64", false},
		"p1 no qualifiers":  {"pkg:apk/wolfi/curl@8.1.2-r0", "pkg:apk/wolfi/curl@8.1.2-r0?arch=x86_64", true},
		"p2 no qualifiers":  {"pkg:apk/wolfi/curl@8.1.2-r0?arch=x86_64", "pkg:apk/wolfi/curl@8.1.2-r0", false},
		"versionless": {
			"pkg:oci/curl",
			"pkg:oci/curl@sha256:47fed8868b46b060efb8699dc40e981a0c785650223e03602d8c4493fc75b68c",
			true,
		},
		"different qualifier": {
			"pkg:oci/curl@sha256:47fed8868b46b060efb8699dc40e981a0c785650223e03602d8c4493fc75b68c?arch=amd64&os=linux",
			"pkg:oci/curl@sha256:47fed8868b46b060efb8699dc40e981a0c785650223e03602d8c4493fc75b68c?arch=arm64&os=linux",
			false,
		},
		"p2 more qualifiers": {
			"pkg:apk/wolfi/curl@8.1.2-r0?arch=x86_64",
			"pkg:apk/wolfi/curl@8.1.2-r0?arch=x86_64&os=linux",
			true,
		},
	} {
		require.Equal(t, tc.mustMatch, PurlMatches(tc.p1, tc.p2), "failed testcase: %s", caseName)
	}
}

func TestDocumentMatches(t *testing.T) {
	now := time.Now()
	for testCase, tc := range map[string]struct {
		sut           *Document
		product       string
		vulnerability string
		subcomponents []string
		mustMach      bool
		numMatches    int
	}{
		"regular match": {
			sut: &Document{
				Metadata: Metadata{Timestamp: &now},
				Statements: []Statement{
					{
						Vulnerability: Vulnerability{ID: "CVE-2023-1255"},
						Products: []Product{
							{
								Component: Component{
									ID: "pkg:oci/alpine@sha256%3A124c7d2707904eea7431fffe91522a01e5a861a624ee31d03372cc1d138a3126",
								},
								Subcomponents: []Subcomponent{
									// {Component: Component{ID: "pkg:apk/alpine/libcrypto3@3.0.8-r3"}},
								},
							},
						},
					},
				},
			},
			product:       "pkg:oci/alpine@sha256%3A124c7d2707904eea7431fffe91522a01e5a861a624ee31d03372cc1d138a3126",
			vulnerability: "CVE-2023-1255",
			mustMach:      true,
			numMatches:    1,
		},
	} {
		matches := tc.sut.Matches(
			tc.vulnerability, tc.product, tc.subcomponents,
		)
		require.Len(t, matches, tc.numMatches, "failed: %s", testCase)
	}
}

func TestDocumentMatchesOrder(t *testing.T) {
	product := "pkg:npm/minimist@1.2.5"
	vuln := "CVE-2021-44906"
	ts := func(s string) *time.Time {
		tm, err := time.Parse(time.RFC3339, s)
		require.NoError(t, err)
		return &tm
	}
	stmt := func(status Status, when *time.Time, note string) Statement {
		return Statement{
			Vulnerability: Vulnerability{Name: VulnerabilityID(vuln)},
			Products:      []Product{{Component: Component{ID: product}}},
			Status:        status,
			Timestamp:     when,
			StatusNotes:   note,
		}
	}

	for name, tc := range map[string]struct {
		statements []Statement
		want       []string
	}{
		"oldest first, latest last": {
			statements: []Statement{
				stmt(StatusAffected, ts("2026-09-20T00:00:00Z"), "second"),
				stmt(StatusNotAffected, ts("2026-09-01T00:00:00Z"), "first"),
			},
			want: []string{"first", "second"},
		},
		"equal timestamps keep document order": {
			statements: []Statement{
				stmt(StatusUnderInvestigation, ts("2026-09-01T00:00:00Z"), "a"),
				stmt(StatusAffected, ts("2026-09-01T00:00:00Z"), "b"),
			},
			want: []string{"a", "b"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			doc := &Document{Metadata: Metadata{Timestamp: ts("2026-10-01T00:00:00Z")}, Statements: tc.statements}
			matches := doc.Matches(vuln, product, nil)
			got := make([]string, 0, len(matches))
			for _, m := range matches {
				got = append(got, m.StatusNotes)
			}
			require.Equal(t, tc.want, got)

			// The last match is the statement EffectiveStatement picks.
			effective := doc.EffectiveStatement(product, vuln)
			require.NotNil(t, effective)
			require.Equal(t, matches[len(matches)-1].StatusNotes, effective.StatusNotes)
		})
	}
}

func TestParseContext(t *testing.T) {
	for tCase, tc := range map[string]struct {
		docData   string
		expected  string
		shouldErr bool
	}{
		"Normal":        {`{"@context": "https://openvex.dev/ns"}`, "https://openvex.dev/ns", false},
		"Other JSON":    {`{"document": { "category": "csaf_vex" } }`, "", false},
		"Invalid JSON":  {`@context": "https://openvex.dev/ns`, "", true},
		"Other json-ld": {`{"@context": "https://spdx.dev/"}`, "", false},
	} {
		res, err := parseContext([]byte(tc.docData))
		if tc.shouldErr {
			require.Error(t, err, tCase)
			continue
		}
		require.NoError(t, err, tCase)
		require.Equal(t, tc.expected, res, tCase)
	}
}

func TestExtractStatements(t *testing.T) {
	t.Parallel()
	tm1 := time.Now()
	tm2 := time.Now().Add(1 * time.Hour)
	tm3 := time.Now().Add(2 * time.Hour)
	var nilTime *time.Time
	for _, tc := range []struct {
		name     string
		sut      *Document
		validate func(*testing.T, []*Statement)
	}{
		{
			"replace-all", &Document{
				Metadata:   Metadata{Timestamp: &tm1, LastUpdated: &tm2},
				Statements: []Statement{{Timestamp: nil, LastUpdated: nil}},
			},
			func(t *testing.T, s []*Statement) {
				t.Helper()
				require.Equal(t, &tm1, s[0].Timestamp)
				require.Equal(t, &tm2, s[0].LastUpdated)
			},
		},
		{
			"replace-ts", &Document{
				Metadata:   Metadata{Timestamp: &tm1, LastUpdated: &tm2},
				Statements: []Statement{{Timestamp: nil, LastUpdated: &tm3}},
			},
			func(t *testing.T, s []*Statement) {
				t.Helper()
				require.Equal(t, &tm1, s[0].Timestamp)
				require.Equal(t, &tm3, s[0].LastUpdated)
			},
		},
		{
			"replace-lu", &Document{
				Metadata:   Metadata{Timestamp: &tm1, LastUpdated: &tm2},
				Statements: []Statement{{Timestamp: &tm3, LastUpdated: nil}},
			},
			func(t *testing.T, s []*Statement) {
				t.Helper()
				require.Equal(t, &tm3, s[0].Timestamp)
				require.Equal(t, &tm2, s[0].LastUpdated)
			},
		},
		{
			"all-nil", &Document{
				Metadata:   Metadata{Timestamp: nil, LastUpdated: nil},
				Statements: []Statement{{Timestamp: nil, LastUpdated: nil}},
			},
			func(t *testing.T, s []*Statement) {
				t.Helper()
				require.Equal(t, nilTime, s[0].Timestamp)
				require.Equal(t, nilTime, s[0].LastUpdated)
			},
		},
		{
			"doc-nil", &Document{
				Metadata:   Metadata{Timestamp: nil, LastUpdated: nil},
				Statements: []Statement{{Timestamp: &tm1, LastUpdated: &tm2}},
			},
			func(t *testing.T, s []*Statement) {
				t.Helper()
				require.Equal(t, &tm1, s[0].Timestamp)
				require.Equal(t, &tm2, s[0].LastUpdated)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.validate(t, tc.sut.ExtractStatements())
		})
	}
}

func TestStatementsByVulnerabilityNilTimestamp(t *testing.T) {
	// A document that omits the top-level timestamp decodes with a nil
	// Timestamp. StatementsByVulnerability must not dereference it.
	data := []byte(`{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.com/vex/test","author":"test","version":1,"statements":[{"vulnerability":{"name":"CVE-2024-9999"},"products":[{"@id":"pkg:golang/example.com/x@1.0"}],"status":"not_affected","justification":"vulnerable_code_not_present"}]}`)

	doc, err := Parse(data)
	require.NoError(t, err)
	require.Nil(t, doc.Timestamp)

	var statements []Statement
	require.NotPanics(t, func() {
		statements = doc.StatementsByVulnerability("CVE-2024-9999")
	})
	require.Len(t, statements, 1)
	require.True(t, statements[0].Vulnerability.Matches("CVE-2024-9999"))
}

func TestMarshalUnsetTimestamp(t *testing.T) {
	require.Equal(t, "1970-01-01T00:00:00Z", UnsetTimestamp.Format(time.RFC3339))

	newDoc := func() *Document {
		doc := New()
		doc.ID = "https://example.com/vex/test"
		doc.Author = "test"
		doc.Timestamp = nil
		doc.Statements = []Statement{{
			Vulnerability: Vulnerability{Name: "CVE-2024-9999"},
			Products:      []Product{{Component: Component{ID: "pkg:golang/example.com/x@1.0"}}},
			Status:        StatusFixed,
		}}
		return &doc
	}

	// A document with no timestamp is written with the origin of Unix time
	doc := newDoc()
	var first bytes.Buffer
	require.NoError(t, doc.ToJSON(&first))
	require.Contains(t, first.String(), `"timestamp": "1970-01-01T00:00:00Z"`)

	// Writing does not change the document, nor its statements
	require.Nil(t, doc.Timestamp)
	require.Nil(t, doc.Statements[0].Timestamp)
	require.NotContains(t, first.String(), `"last_updated"`)

	// The output is the same on every run
	var second bytes.Buffer
	require.NoError(t, newDoc().ToJSON(&second))
	require.Equal(t, first.String(), second.String())

	// It parses back, with the date it was written with, and stays the
	// same from then on
	parsed, err := Parse(first.Bytes())
	require.NoError(t, err)
	require.NotNil(t, parsed.Timestamp)
	require.True(t, parsed.Timestamp.Equal(UnsetTimestamp))

	var third bytes.Buffer
	require.NoError(t, parsed.ToJSON(&third))
	require.Equal(t, first.String(), third.String())

	// A document with a timestamp keeps it
	now := time.Date(2026, 1, 15, 10, 0, 0, 0, time.FixedZone("CST", -6*3600))
	doc.Timestamp = &now
	var dated bytes.Buffer
	require.NoError(t, doc.ToJSON(&dated))
	require.Contains(t, dated.String(), `"timestamp": "2026-01-15T16:00:00Z"`)
}
