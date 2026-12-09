// Copyright 2026 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package attestation

import (
	"bytes"
	"errors"
	"fmt"

	cattestation "github.com/policylabs/attestation"

	"github.com/openvex/go-vex/pkg/vex"
)

// PredicateType is the type of the attestations of OpenVEX documents: the
// context locator of the version of the specification the document is
// written in. It is the type written to new attestations.
var PredicateType cattestation.PredicateType = "https://openvex.dev/ns/v0.2.0"

// PredicateTypeUnversioned is the type of OpenVEX attestations without a
// version of the specification. Attestations are found with it in the wild:
// it is read as PredicateType but never written.
//
// Note that this is about the predicate type of an attestation. In the
// @context of a document, the unversioned locator has another meaning.
var PredicateTypeUnversioned cattestation.PredicateType = vex.TypeURI

// PredicateTypes are the predicate types of OpenVEX attestations, the ones
// to look for when searching for them.
var PredicateTypes = []cattestation.PredicateType{
	PredicateType,
	PredicateTypeUnversioned,
}

// NormalizePredicateType returns the official predicate type a predicate
// type of an OpenVEX attestation stands for: PredicateType for itself and
// for the unversioned type. The bool is false when the type is not one of
// an OpenVEX attestation.
func NormalizePredicateType(t cattestation.PredicateType) (cattestation.PredicateType, bool) {
	switch t {
	case PredicateType, PredicateTypeUnversioned:
		return PredicateType, true
	default:
		return "", false
	}
}

var _ cattestation.Predicate = (*Predicate)(nil)

type Predicate struct {
	// The document is embedded through the vex.VEX alias on purpose: the
	// alias name becomes the promoted field name, so callers can keep using
	// Predicate.VEX. Embedding vex.Document would rename the field.
	vex.VEX
	verification cattestation.Verification `json:"-"`
	origin       cattestation.Subject
}

func NewPredicate(doc *vex.Document) *Predicate {
	if doc == nil {
		d := vex.New()
		doc = &d
	}

	return &Predicate{
		VEX: *doc,
	}
}

func (p *Predicate) GetType() cattestation.PredicateType {
	return cattestation.PredicateType(p.Context)
}

func (p *Predicate) SetType(t cattestation.PredicateType) error {
	if p.Context == "" {
		return errors.New("vex document has empty context")
	}
	// The unversioned type stands for the versioned one
	if normalized, ok := NormalizePredicateType(t); ok {
		t = normalized
	}
	if p.Context != string(t) {
		return fmt.Errorf("unable to set predicate type, document is %s", p.Context)
	}
	return nil
}

func (p *Predicate) GetParsed() any {
	return p.VEX
}

func (p *Predicate) GetData() []byte {
	var b bytes.Buffer
	if err := p.ToJSON(&b); err != nil {
		return nil
	}

	return b.Bytes()
}

func (p *Predicate) GetVerification() cattestation.Verification {
	return p.verification
}

func (p *Predicate) GetOrigin() cattestation.Subject {
	return p.origin
}

func (p *Predicate) SetOrigin(org cattestation.Subject) {
	p.origin = org
}

func (p *Predicate) SetVerification(v cattestation.Verification) {
	p.verification = v
}
