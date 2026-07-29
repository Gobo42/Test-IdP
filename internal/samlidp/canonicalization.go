package samlidp

import (
	"fmt"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/russellhaering/goxmldsig/etreeutils"

	"testidp/internal/sps"
)

type ancestorAwareCanonicalizer struct {
	delegate dsig.Canonicalizer
}

func (c ancestorAwareCanonicalizer) Canonicalize(
	element *etree.Element,
) ([]byte, error) {
	if element == nil {
		return nil, fmt.Errorf("canonicalize: element is missing")
	}
	parentContext, err := etreeutils.NSBuildParentContext(element)
	if err != nil {
		return nil, fmt.Errorf("canonicalize: build namespace context: %w", err)
	}
	detached, err := etreeutils.NSDetatch(parentContext, element)
	if err != nil {
		return nil, fmt.Errorf("canonicalize: materialize namespace context: %w", err)
	}
	return c.delegate.Canonicalize(detached)
}

func (c ancestorAwareCanonicalizer) Algorithm() dsig.AlgorithmID {
	return c.delegate.Algorithm()
}

func canonicalizerFor(method string) (dsig.Canonicalizer, error) {
	var canonicalizer dsig.Canonicalizer
	switch method {
	case sps.CanonicalizationExclusive10:
		canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	case sps.CanonicalizationInclusive11:
		canonicalizer = dsig.MakeC14N11Canonicalizer()
	case sps.CanonicalizationInclusive10:
		canonicalizer = dsig.MakeC14N10RecCanonicalizer()
	default:
		return nil, fmt.Errorf("unsupported canonicalization method %q", method)
	}
	return ancestorAwareCanonicalizer{delegate: canonicalizer}, nil
}
