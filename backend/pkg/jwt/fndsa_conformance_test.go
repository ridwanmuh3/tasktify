package jwt_test

import (
	"crypto"
	"errors"
	"testing"

	"github.com/ridwanmuh3/tasktify/pkg/fndsa"
	"github.com/ridwanmuh3/tasktify/pkg/jwt"
)

func TestConformance_FNDSAPureModeInteroperability(t *testing.T) {
	skey, vkey := mustFNDSAKeyPair(t, 9)
	precomputed := newPrecomputedFNDSAMethod(t, skey)
	signingInput := "eyJhbGciOiJGTi1EU0EtNTEyIiwidHlwIjoiYXQrand0In0.eyJzdWIiOiJ1c2VyLTEifQ"

	dynSig, err := jwt.SigningMethodFN512.Sign(signingInput, skey)
	if err != nil {
		t.Fatalf("dynamic Sign failed: %v", err)
	}
	preSig, err := precomputed.Sign(signingInput, nil)
	if err != nil {
		t.Fatalf("precomputed Sign failed: %v", err)
	}

	// Both JWT signing methods must produce standard Pure FN-DSA (id=0) signatures
	// verifiable by a raw fndsa.Verify call without JWT wrapper assumptions.
	if !fndsa.Verify(vkey, fndsa.DOMAIN_NONE, crypto.Hash(0), []byte(signingInput), dynSig) {
		t.Fatal("dynamic JWT signature failed raw Pure FN-DSA verification")
	}
	if !fndsa.Verify(vkey, fndsa.DOMAIN_NONE, crypto.Hash(0), []byte(signingInput), preSig) {
		t.Fatal("precomputed JWT signature failed raw Pure FN-DSA verification")
	}
	// Must NOT verify under mismatched pre-hash mode.
	if fndsa.Verify(vkey, fndsa.DOMAIN_NONE, crypto.SHA3_256, []byte(signingInput), preSig) {
		t.Fatal("pure FN-DSA signature verified under non-standard SHA3-256 raw mode")
	}
}

func TestConformance_FNDSADegreeBindingAndSentinelErrors(t *testing.T) {
	skey512, vkey512 := mustFNDSAKeyPair(t, 9)
	skey1024, vkey1024 := mustFNDSAKeyPair(t, 10)

	sig1024, err := jwt.SigningMethodFN1024.Sign("header.payload", skey1024)
	if err != nil {
		t.Fatalf("FN1024 sign failed: %v", err)
	}

	// SigningMethodFN512 must reject FN-DSA-1024 private & public keys.
	if _, err := jwt.SigningMethodFN512.Sign("header.payload", skey1024); err == nil {
		t.Fatal("SigningMethodFN512 signed with FN-DSA-1024 key")
	}
	if err := jwt.SigningMethodFN512.Verify("header.payload", sig1024, vkey1024); err == nil {
		t.Fatal("SigningMethodFN512 verified FN-DSA-1024 key and signature")
	}

	// Invalid signature must satisfy errors.Is(err, jwt.ErrSignatureInvalid) on both variants.
	sig512, err := jwt.SigningMethodFN512.Sign("header.payload", skey512)
	if err != nil {
		t.Fatalf("FN512 sign failed: %v", err)
	}
	sig512[len(sig512)/2] ^= 0xFF

	precomputed := newPrecomputedFNDSAMethod(t, skey512)
	for _, tc := range []struct {
		name   string
		method jwt.SigningMethod
	}{
		{"dynamic", jwt.SigningMethodFN512},
		{"precomputed", precomputed},
	} {
		err := tc.method.Verify("header.payload", sig512, vkey512)
		if !errors.Is(err, jwt.ErrSignatureInvalid) {
			t.Fatalf("%s Verify invalid sig err = %v, want ErrSignatureInvalid", tc.name, err)
		}
	}
}
