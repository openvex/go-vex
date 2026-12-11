/*
Copyright 2023 The OpenVEX Authors
SPDX-License-Identifier: Apache-2.0
*/

package vex

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/package-url/packageurl-go"
)

const (
	// TypeURI is the type used to describe VEX documents, e.g. within [in-toto
	// statements].
	//
	// [in-toto statements]: https://github.com/in-toto/attestation/blob/main/spec/README.md#statement
	TypeURI = "https://openvex.dev/ns"

	// SpecVersion is the latest released version of the openvex. This constant
	// is used to form the context URL when generating new documents.
	SpecVersion = "0.2.0"

	// DefaultAuthor is the default value for a document's Author field.
	DefaultAuthor = "Unknown Author"

	// DefaultRole is the default value for a document's AuthorRole field.
	DefaultRole = ""

	// Context is the URL of the json-ld context definition
	Context = "https://openvex.dev/ns"

	// PublicNamespace is the public openvex namespace for common @ids
	PublicNamespace = "https://openvex.dev/docs"

	// NoActionStatementMsg is the action statement that informs that there is no action statement :/
	NoActionStatementMsg = "No action statement provided"

	errMsgParse = "error"
)

// DefaultNamespace is the URL that will be used to generate new IRIs for generated
// documents and nodes. It is set to the OpenVEX public namespace by default.
var DefaultNamespace = PublicNamespace

// Document represents a VEX document and all of its contained information.
type Document struct {
	Metadata
	Statements []Statement `json:"statements"`
}

// VEX is an alias of [Document], kept for backwards compatibility with code
// written before the type was renamed. New code should use Document.
//
// See https://github.com/openvex/go-vex/issues/8
type VEX = Document

// The Metadata type represents the metadata associated with a VEX document.
type Metadata struct {
	// Context is the URL pointing to the jsonld context definition
	Context string `json:"@context"`

	// ID is the identifying string for the VEX document. This should be unique per
	// document.
	ID string `json:"@id"`

	// Author is the identifier for the author of the VEX statement, ideally a common
	// name, may be a URI. [author] is an individual or organization. [author]
	// identity SHOULD be cryptographically associated with the signature of the VEX
	// statement or document or transport.
	Author string `json:"author"`

	// AuthorRole describes the role of the document Author.
	AuthorRole string `json:"role,omitempty"`

	// Timestamp defines the time at which the document was issued. The
	// specification requires it: a document without one is written with
	// UnsetTimestamp in its place, see MarshalJSON.
	Timestamp *time.Time `json:"timestamp"`

	// LastUpdated marks the time when the document had its last update. When the
	// document changes both version and this field should be updated.
	LastUpdated *time.Time `json:"last_updated,omitempty"`

	// Version is the document version. It must be incremented when any content
	// within the VEX document changes, including any VEX statements included within
	// the VEX document.
	Version int `json:"version"`

	// Tooling expresses how the VEX document and contained VEX statements were
	// generated. It's optional. It may specify tools or automated processes used in
	// the document or statement generation.
	Tooling string `json:"tooling,omitempty"`

	// Supplier is retained for source compatibility.
	//
	// Deprecated: OpenVEX no longer defines a document-level supplier. This field
	// is ignored when encoding and decoding JSON.
	Supplier string `json:"-"`
}

// New returns a new, initialized VEX document.
func New() Document {
	now := time.Now()
	t, err := DateFromEnv()
	if err != nil {
		slog.Warn(err.Error())
	}
	if t != nil {
		now = *t
	}
	return Document{
		Metadata: Metadata{
			Context:    ContextLocator(),
			Author:     DefaultAuthor,
			AuthorRole: DefaultRole,
			Version:    1,
			Timestamp:  &now,
		},
		Statements: []Statement{},
	}
}

// ToJSON serializes the VEX document to JSON and writes it to the passed writer.
// A document with no timestamp is written with UnsetTimestamp, see MarshalJSON.
func (vexDoc *Document) ToJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)

	if err := enc.Encode(vexDoc); err != nil {
		return fmt.Errorf("encoding vex document: %w", err)
	}
	return nil
}

// UnsetTimestamp is the timestamp written to documents that have none: the
// origin of Unix time, 1970-01-01T00:00:00Z.
//
// The specification requires documents to have a timestamp. Writing a fixed
// date keeps the output valid and the same on every run, which the current
// time would not. As the earliest date in use, the statements of a document
// carrying it lose to those of any dated document when the latest statement
// is looked for, as befits data of unknown date.
//
// This is a pilot. A later release may refuse to write a document without a
// timestamp, set one in the documents you write.
var UnsetTimestamp = time.Unix(0, 0).UTC()

// MarshalJSON the document object overrides its marshaling function to normalize
// the timezones in all dates to Zulu.
//
// A document with no timestamp is written with UnsetTimestamp, as documents
// are required to have one. The document itself is not modified. When read
// back, such a document has UnsetTimestamp as its timestamp.
func (vexDoc *Document) MarshalJSON() ([]byte, error) {
	type alias Document
	var lu string

	ts := UnsetTimestamp.Format(time.RFC3339)
	if vexDoc.Timestamp != nil {
		ts = vexDoc.Timestamp.UTC().Format(time.RFC3339)
	}
	if vexDoc.LastUpdated != nil {
		lu = vexDoc.LastUpdated.UTC().Format(time.RFC3339)
	}

	return json.Marshal(&struct {
		*alias
		TimeZonedTimestamp   string `json:"timestamp"`
		TimeZonedLastUpdated string `json:"last_updated,omitempty"`
	}{
		TimeZonedTimestamp:   ts,
		TimeZonedLastUpdated: lu,
		alias:                (*alias)(vexDoc),
	})
}

// EffectiveStatement returns the latest VEX statement for a given product and
// vulnerability, that is the statement that contains the latest data about
// impact to a given product.
func (vexDoc *Document) EffectiveStatement(product, vulnID string) (s *Statement) {
	statements := vexDoc.Statements
	var t time.Time
	if vexDoc.Timestamp != nil {
		t = *vexDoc.Timestamp
	}

	SortStatements(statements, t)

	// SortStatements orders by vulnerability name before timestamp, so the last
	// matching statement is the one with the highest name, not the newest one.
	// Aliases mean a single query legitimately matches statements filed under
	// more than one name, so compare the timestamps of the matches instead.
	var (
		newest     *Statement
		newestTime time.Time
	)

	for i := range statements {
		if !statements[i].Matches(vulnID, product, nil) {
			continue
		}

		stmtTime := t
		if statements[i].Timestamp != nil && !statements[i].Timestamp.IsZero() {
			stmtTime = *statements[i].Timestamp
		}

		// Not Before, so that the sort order still decides ties.
		if newest == nil || !stmtTime.Before(newestTime) {
			newest = &statements[i]
			newestTime = stmtTime
		}
	}

	return newest
}

// StatementFromID returns a statement for a given vulnerability if there is one.
//
// Deprecated: vex.StatementFromID is deprecated and will be removed in an upcoming version
func (vexDoc *Document) StatementFromID(id string) *Statement {
	slog.Warn("vex.StatementFromID is deprecated and will be removed in an upcoming version")
	for i := range vexDoc.Statements {
		if string(vexDoc.Statements[i].Vulnerability.Name) == id && len(vexDoc.Statements[i].Products) > 0 {
			return vexDoc.EffectiveStatement(vexDoc.Statements[i].Products[0].ID, id)
		}
	}
	return nil
}

// Matches returns every VEX statement in the document that applies to the
// given vulnerability, product and subcomponents, not just the latest one.
//
// The statements are sorted with SortStatements: by vulnerability name, then
// oldest first, with statements that have no timestamp taking the document
// timestamp. Statements with equal timestamps keep their document order. When
// all matches share a vulnerability name, the last one is the latest. Matches
// can be filed under different names when a query hits aliases, so use
// EffectiveStatement to get the statement that currently applies.
func (vexDoc *Document) Matches(vulnID, product string, subcomponents []string) []Statement {
	statements := vexDoc.Statements
	var t time.Time
	if vexDoc.Timestamp != nil {
		t = *vexDoc.Timestamp
	}

	matches := []Statement{}

	// Collect in document order so that, after the stable sort, ties are
	// broken the same way as in EffectiveStatement.
	for i := range statements {
		if statements[i].Matches(vulnID, product, subcomponents) {
			matches = append(matches, statements[i])
		}
	}

	SortStatements(matches, t)
	return matches
}

// CanonicalHash returns a hash representing the state of impact statements
// expressed in it. This hash should be constant as long as the impact
// statements are not modified. Changes in extra information and metadata
// will not alter the hash.
//
// Note that CanonicalHash sorts the document's statements in place.
func (vexDoc *Document) CanonicalHash() (string, error) {
	// Here's the algo:

	if vexDoc.Timestamp == nil {
		return "", errors.New("document timestamp is required to compute canonical hash")
	}
	docUnix := strconv.FormatInt(vexDoc.Timestamp.Unix(), 10)

	// The canonicalization string is accumulated in a single builder so the
	// cost stays linear in the size of the document. Only the per-product
	// fragments are materialized as strings because they need to be sorted.
	var cs strings.Builder

	// 1. Start with the document date. In unixtime to avoid format variance.
	cs.WriteString(docUnix)

	// 2. Document version
	cs.WriteString(":")
	cs.WriteString(strconv.Itoa(vexDoc.Version))

	// 3. Author identity
	cs.WriteString(":")
	cs.WriteString(vexDoc.Author)

	// 4. Sort the statements
	stmts := vexDoc.Statements
	SortStatements(stmts, *vexDoc.Timestamp)

	// 5. Now add the data from each statement
	var prod, sub strings.Builder
	var prods, subs []string
	for i := range stmts {
		s := &stmts[i]
		// 5a. Vulnerability
		writeVulnerabilityCString(&cs, &s.Vulnerability)
		// 5b. Status + Justification
		cs.WriteString(":")
		cs.WriteString(string(s.Status))
		cs.WriteString(":")
		cs.WriteString(string(s.Justification))
		// 5c. Statement time, in unixtime. If it exists, if not the doc's
		cs.WriteString(":")
		if s.Timestamp != nil {
			cs.WriteString(strconv.FormatInt(s.Timestamp.Unix(), 10))
		} else {
			cs.WriteString(docUnix)
		}
		// 5d. Sorted product strings
		prods = prods[:0]
		for j := range s.Products {
			p := &s.Products[j]
			prod.Reset()
			writeComponentCString(&prod, &p.Component)
			// A product's subcomponents name the parts of it the statement
			// is about, so the list is a set and its fragments are sorted
			// for the same reason the product fragments are: writing the
			// same subcomponents in another order says the same thing and
			// has to hash the same.
			subs = subs[:0]
			for k := range p.Subcomponents {
				sub.Reset()
				writeComponentCString(&sub, &p.Subcomponents[k].Component)
				subs = append(subs, sub.String())
			}
			slices.Sort(subs)
			for _, scs := range subs {
				prod.WriteString(scs)
			}
			prods = append(prods, prod.String())
		}
		slices.Sort(prods)
		for j, ps := range prods {
			if j > 0 {
				cs.WriteString(":")
			}
			cs.WriteString(ps)
		}
	}

	// 6. Hash the string in sha256 and return
	sum := sha256.Sum256([]byte(cs.String()))
	return hex.EncodeToString(sum[:]), nil
}

// writeComponentCString writes a string concatenating the data of a component
// this internal function is meant to generate a predicatable string to generate
// the document's CanonicalHash
func writeComponentCString(w *strings.Builder, c *Component) {
	w.WriteString(":")
	w.WriteString(c.ID)

	// Map iteration order is not defined, so both maps are walked in sorted
	// key order. Without this the same component produces a different string
	// on every run as soon as it carries more than one hash or identifier.
	algos := make([]Algorithm, 0, len(c.Hashes))
	for algo := range c.Hashes {
		algos = append(algos, algo)
	}
	slices.Sort(algos)
	for _, algo := range algos {
		w.WriteString(":")
		w.WriteString(string(algo))
		w.WriteString("@")
		w.WriteString(string(c.Hashes[algo]))
	}

	idTypes := make([]IdentifierType, 0, len(c.Identifiers))
	for t := range c.Identifiers {
		idTypes = append(idTypes, t)
	}
	slices.Sort(idTypes)
	for _, t := range idTypes {
		w.WriteString(":")
		w.WriteString(string(t))
		w.WriteString("@")
		w.WriteString(c.Identifiers[t])
	}
}

// writeVulnerabilityCString writes a string concatenating the vulnerability
// elements into a reproducible string that can be used to hash or index the
// vulnerability data or the statement.
func writeVulnerabilityCString(w *strings.Builder, v *Vulnerability) {
	w.WriteString(":")
	w.WriteString(v.ID)
	w.WriteString(":")
	w.WriteString(string(v.Name))
	w.WriteString(":")

	aliases := make([]string, 0, len(v.Aliases))
	for i := range v.Aliases {
		aliases = append(aliases, string(v.Aliases[i]))
	}
	slices.Sort(aliases)
	for i, a := range aliases {
		if i > 0 {
			w.WriteString(":")
		}
		w.WriteString(a)
	}
}

// GenerateCanonicalID generates an ID for the document. The ID will be
// based on the canonicalization hash. This means that documents
// with the same impact statements will always get the same ID.
// Trying to generate the id of a doc with an existing ID will
// not do anything.
func (vexDoc *Document) GenerateCanonicalID() (string, error) {
	if vexDoc.ID != "" {
		return vexDoc.ID, nil
	}
	cHash, err := vexDoc.CanonicalHash()
	if err != nil {
		return "", fmt.Errorf("getting canonical hash: %w", err)
	}

	// For common namespaced documents we namespace them into /public
	vexDoc.ID = fmt.Sprintf("%s/public/vex-%s", DefaultNamespace, cHash)
	return vexDoc.ID, nil
}

// DateFromEnv returns a time object representing the time specified in the
// `SOURCE_DATE_EPOCH` environment variable, whose value can be specified as
// either UNIX seconds or as a RFC3339 value.
func DateFromEnv() (*time.Time, error) {
	// Support env var for reproducible vexing
	d := os.Getenv("SOURCE_DATE_EPOCH")
	if d == "" {
		return nil, nil
	}

	var t time.Time
	sec, err := strconv.ParseInt(d, 10, 64)
	if err == nil {
		t = time.Unix(sec, 0)
	} else {
		t, err = time.Parse(time.RFC3339, d)
		if err != nil {
			return nil, fmt.Errorf("failed to parse env var SOURCE_DATE_EPOCH: %w", err)
		}
	}
	return &t, nil
}

// ContextLocator returns the locator string for the current OpenVEX version.
func ContextLocator() string {
	return fmt.Sprintf("%s/v%s", Context, SpecVersion)
}

// PurlMatches returns true if purl1 matches the more specific purl2. It takes into
// account all segments of the pURL, including qualifiers. purl1 is considered to
// be more general and purl2 more specific and thus, the following considerations
// are made when matching:
//
//   - If purl1 does not have a version, it will match any version in purl2
//   - If purl1 has qualifers, purl2 must have the same set of qualifiers to match.
//   - Inversely, purl2 can have any number of qualifiers not found on purl1 and
//     still match.
//   - If any of the purls is invalid, the function returns false.
//
// Purl version ranges are not supported yet but they will be in a future version
// of this matching function.
func PurlMatches(purl1, purl2 string) bool {
	p1, err := packageurl.FromString(purl1)
	if err != nil {
		return false
	}
	p2, err := packageurl.FromString(purl2)
	if err != nil {
		return false
	}

	if p1.Type != p2.Type {
		return false
	}

	if p1.Namespace != p2.Namespace {
		return false
	}

	if p1.Name != p2.Name {
		return false
	}

	if p1.Version != "" && p2.Version == "" {
		return false
	}

	if p1.Version != p2.Version && p1.Version != "" && p2.Version != "" {
		return false
	}

	p1q := p1.Qualifiers.Map()
	p2q := p2.Qualifiers.Map()

	// All qualifiers in p1 must be in p2 to match
	for k, v1 := range p1q {
		if v2, ok := p2q[k]; !ok || v1 != v2 {
			return false
		}
	}
	return true
}

// StatementsByVulnerability returns a list of statements that apply to a
// vulnerability ID. These are guaranteed to be ordered according to the VEX
// history.
func (vexDoc *Document) StatementsByVulnerability(id string) []Statement {
	ret := []Statement{}
	for i := range vexDoc.Statements {
		if vexDoc.Statements[i].Vulnerability.Matches(id) {
			ret = append(ret, vexDoc.Statements[i])
		}
	}
	var t time.Time
	if vexDoc.Timestamp != nil {
		t = *vexDoc.Timestamp
	}
	SortStatements(ret, t)
	return ret
}

// ExtractStatements extracts the statements from the document with the dates
// inherited from the encapsuling doc to make them stand alone.
func (vexDoc *Document) ExtractStatements() []*Statement {
	ret := make([]*Statement, 0, len(vexDoc.Statements))

	// Cycle the VEX statements, copy each and complete the dates
	for i := range vexDoc.Statements {
		nstatement := vexDoc.Statements[i].DeepCopy()

		// Carry over the dates from the doc
		if nstatement.Timestamp == nil {
			nstatement.Timestamp = vexDoc.Timestamp
		}
		if nstatement.LastUpdated == nil {
			nstatement.LastUpdated = vexDoc.LastUpdated
		}
		ret = append(ret, nstatement)
	}
	return ret
}
