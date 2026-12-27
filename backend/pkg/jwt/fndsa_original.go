package jwt

import (
	"crypto"
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/ridwanmuh3/tasktify/pkg/fndsa"
)

type SigningMethodFNDSA struct {
	Name string
}

var (
	ErrFNDSASignatureInvalid = errors.New("FN-DSA signature is invalid")
	SigningMethodFN512       *SigningMethodFNDSA
	SigningMethodFN1024      *SigningMethodFNDSA
)

func init() {
	SigningMethodFN512 = &SigningMethodFNDSA{AlgFNDSA512}
	RegisterSigningMethod(SigningMethodFN512.Alg(), func() SigningMethod {
		return SigningMethodFN512
	})

	SigningMethodFN1024 = &SigningMethodFNDSA{AlgFNDSA1024}
	RegisterSigningMethod(SigningMethodFN1024.Alg(), func() SigningMethod {
		return SigningMethodFN1024
	})
}

func (m *SigningMethodFNDSA) Alg() string {
	return m.Name
}

// Verify implements token verification for the SigningMethod (Pure FN-DSA, id=0).
// For this verify method, key must be an []byte
func (m *SigningMethodFNDSA) Verify(signingString string, sig []byte, key any) error {
	fndsaKey, ok := key.([]byte)
	if !ok {
		return newError("FN-DSA verify expects []byte", ErrInvalidKeyType)
	}
	if err := m.validatePublicKey(fndsaKey); err != nil {
		return err
	}

	isValid := fndsa.Verify(fndsaKey, fndsa.DOMAIN_NONE, crypto.Hash(0), []byte(signingString), sig)
	if !isValid {
		return newError("FN-DSA: verification error", ErrSignatureInvalid, ErrFNDSASignatureInvalid)
	}

	return nil
}

// Sign implements token signing for the SigningMethod (Pure FN-DSA, id=0).
// For this signing method, key must be an []byte
func (m *SigningMethodFNDSA) Sign(signingString string, key any) ([]byte, error) {
	fndsaKey, ok := key.([]byte)
	if !ok {
		return nil, newError("FN-DSA sign expects []byte", ErrInvalidKeyType)
	}
	if err := m.validatePrivateKey(fndsaKey); err != nil {
		return nil, err
	}

	signature, err := fndsa.Sign(rand.Reader, fndsaKey, fndsa.DOMAIN_NONE, crypto.Hash(0), []byte(signingString))
	if err != nil {
		return nil, newError("FN-DSA: signing error", err)
	}

	return signature, nil
}

func (m *SigningMethodFNDSA) SignPrecompute() bool {
	return false
}

func (m *SigningMethodFNDSA) expectedLogN() (uint, error) {
	switch m.Alg() {
	case AlgFNDSA512:
		return 9, nil
	case AlgFNDSA1024:
		return 10, nil
	default:
		return 0, newError("unsupported FN-DSA algorithm", ErrInvalidKey)
	}
}

func (m *SigningMethodFNDSA) validatePublicKey(key []byte) error {
	logn, err := m.expectedLogN()
	if err != nil {
		return err
	}
	if len(key) != fndsa.VerifyingKeySize(logn) || (key[0]&0xF0) != 0x00 || uint(key[0]&0x0F) != logn {
		return newError(fmt.Sprintf("FN-DSA public key does not match %s", m.Alg()), ErrInvalidKey)
	}
	return nil
}

func (m *SigningMethodFNDSA) validatePrivateKey(key []byte) error {
	logn, err := m.expectedLogN()
	if err != nil {
		return err
	}
	if len(key) != fndsa.SigningKeySize(logn) || (key[0]&0xF0) != 0x50 || uint(key[0]&0x0F) != logn {
		return newError(fmt.Sprintf("FN-DSA private key does not match %s", m.Alg()), ErrInvalidKey)
	}
	return nil
}
