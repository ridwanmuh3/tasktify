package fndsa

import (
	"bytes"
	"crypto"
	"testing"
	"unsafe"

	sha3 "golang.org/x/crypto/sha3"
)

func TestConformance_FNDSAParameterSizes(t *testing.T) {
	cases := []struct {
		logn    uint
		wantVK  int
		wantSK  int
		wantSig int
	}{
		{logn: 9, wantVK: 897, wantSK: 1345, wantSig: 666},
		{logn: 10, wantVK: 1793, wantSK: 2369, wantSig: 1280},
	}

	for _, tc := range cases {
		if got := VerifyingKeySize(tc.logn); got != tc.wantVK {
			t.Fatalf("VerifyingKeySize(%d) = %d, want %d", tc.logn, got, tc.wantVK)
		}
		if got := SigningKeySize(tc.logn); got != tc.wantSK {
			t.Fatalf("SigningKeySize(%d) = %d, want %d", tc.logn, got, tc.wantSK)
		}
		if got := SignatureSize(tc.logn); got != tc.wantSig {
			t.Fatalf("SignatureSize(%d) = %d, want %d", tc.logn, got, tc.wantSig)
		}

		var seed [32]byte
		seed[0] = byte(tc.logn)
		sk, vk, err := KeyGen(tc.logn, bytes.NewReader(seed[:]))
		if err != nil {
			t.Fatalf("KeyGen(%d): %v", tc.logn, err)
		}
		if sk[0] != byte(0x50+tc.logn) || vk[0] != byte(0x00+tc.logn) {
			t.Fatalf("unexpected key headers: sk=0x%02x vk=0x%02x", sk[0], vk[0])
		}
		sig, err := Sign(nil, sk, DOMAIN_NONE, 0, []byte("conformance-msg"))
		if err != nil {
			t.Fatalf("Sign(%d): %v", tc.logn, err)
		}
		if sig[0] != byte(0x30+tc.logn) || len(sig) != tc.wantSig {
			t.Fatalf("unexpected sig header/len: 0x%02x/%d", sig[0], len(sig))
		}
	}
}

func TestConformance_VerifyFailsClosedOnHashToPointErrors(t *testing.T) {
	var seed [32]byte
	seed[0] = 0x42
	sk, vk, err := KeyGen(9, bytes.NewReader(seed[:]))
	if err != nil {
		t.Fatalf("KeyGen: %v", err)
	}
	msg := []byte("fail-closed conformance test")
	sig, err := Sign(nil, sk, DOMAIN_NONE, 0, msg)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	// Oversized domain context (>255 bytes) must fail in both Sign and Verify.
	oversizedCtx := DomainContext(bytes.Repeat([]byte("a"), 256))
	if _, err := Sign(nil, sk, oversizedCtx, 0, msg); err == nil {
		t.Fatal("Sign accepted >255-byte context")
	}
	if Verify(vk, oversizedCtx, 0, msg, sig) {
		t.Fatal("Verify accepted >255-byte context instead of failing closed")
	}

	// Unsupported pre-hash identifier must fail in both Sign and Verify.
	invalidHash := crypto.Hash(99)
	if _, err := Sign(nil, sk, DOMAIN_NONE, invalidHash, msg); err == nil {
		t.Fatal("Sign accepted unsupported hash identifier")
	}
	if Verify(vk, DOMAIN_NONE, invalidHash, msg, sig) {
		t.Fatal("Verify accepted unsupported hash identifier instead of failing closed")
	}

	// External mu mode (id=0xFFFFFFFF) must fail closed unless len(data) == 64.
	extMuID := crypto.Hash(0xFFFFFFFF)
	if _, err := Sign(nil, sk, DOMAIN_NONE, extMuID, []byte("short-mu")); err == nil {
		t.Fatal("Sign accepted non-64-byte external mu")
	}
	if Verify(vk, DOMAIN_NONE, extMuID, []byte("short-mu"), sig) {
		t.Fatal("Verify accepted non-64-byte external mu instead of failing closed")
	}
}

func TestConformance_PureVsPreHashModes(t *testing.T) {
	var seed [32]byte
	seed[0] = 0x77
	sk, vk, err := KeyGen(9, bytes.NewReader(seed[:]))
	if err != nil {
		t.Fatalf("KeyGen: %v", err)
	}
	ps, err := NewPrecomputedSigner(sk)
	if err != nil {
		t.Fatalf("NewPrecomputedSigner: %v", err)
	}

	msg := []byte("pure-vs-prehash-conformance")
	digest := sha3.Sum256(msg)

	// Pure FN-DSA (id=0)
	sigPure, err := ps.Sign(nil, DOMAIN_NONE, 0, msg)
	if err != nil {
		t.Fatalf("pure sign: %v", err)
	}
	if !Verify(vk, DOMAIN_NONE, 0, msg, sigPure) {
		t.Fatal("pure signature rejected under pure mode")
	}
	if Verify(vk, DOMAIN_NONE, crypto.SHA3_256, digest[:], sigPure) {
		t.Fatal("pure signature accepted under SHA3-256 pre-hash mode")
	}

	// HashFN-DSA (id=SHA3-256 over 32-byte digest)
	sigHash, err := ps.Sign(nil, DOMAIN_NONE, crypto.SHA3_256, digest[:])
	if err != nil {
		t.Fatalf("pre-hash sign: %v", err)
	}
	if !Verify(vk, DOMAIN_NONE, crypto.SHA3_256, digest[:], sigHash) {
		t.Fatal("pre-hash signature rejected under SHA3-256 pre-hash mode")
	}
	if Verify(vk, DOMAIN_NONE, 0, msg, sigHash) || Verify(vk, DOMAIN_NONE, 0, digest[:], sigHash) {
		t.Fatal("pre-hash signature accepted under pure mode")
	}
}

func TestConformance_PrecomputedBitExactEquivalenceAllDegrees(t *testing.T) {
	contexts := []DomainContext{
		DOMAIN_NONE,
		DomainContext([]byte("tasktify-conformance-ctx")),
	}
	for logn := uint(2); logn <= 10; logn++ {
		var kseed [32]byte
		for i := range kseed {
			kseed[i] = byte(int(logn)*29 + i*7)
		}
		sk, vk, err := KeyGen(logn, bytes.NewReader(kseed[:]))
		if err != nil {
			t.Fatalf("KeyGen(%d): %v", logn, err)
		}
		var ps *PrecomputedSigner
		if logn >= 9 {
			ps, err = NewPrecomputedSigner(sk)
		} else {
			ps, err = NewPrecomputedSignerWeak(sk)
		}
		if err != nil {
			t.Fatalf("NewPrecomputedSigner(%d): %v", logn, err)
		}

		for ci, ctx := range contexts {
			for mode := 0; mode < 3; mode++ {
				var sseed [40]byte
				for i := range sseed {
					sseed[i] = byte(int(logn)*13 + ci*31 + mode*53 + i)
				}
				msg := []byte("jwt-header.jwt-payload-conformance")
				id := crypto.Hash(0)
				data := msg
				switch mode {
				case 1:
					id = crypto.SHA3_256
					h := sha3.Sum256(msg)
					data = h[:]
				case 2:
					id = crypto.Hash(0xFFFFFFFF)
					hvk := HashedVrfyKeyFromVrfyKey(vk)
					mu, err := ComputeMu(hvk, ctx, 0, msg)
					if err != nil {
						t.Fatalf("ComputeMu (logn=%d): %v", logn, err)
					}
					data = mu
				}

				var dynSig []byte
				if logn < 9 {
					dynSig, err = SignWeak(bytes.NewReader(sseed[:]), sk, ctx, id, data)
				} else {
					dynSig, err = Sign(bytes.NewReader(sseed[:]), sk, ctx, id, data)
				}
				if err != nil {
					t.Fatalf("dyn sign (logn=%d): %v", logn, err)
				}
				preSig, err := ps.Sign(bytes.NewReader(sseed[:]), ctx, id, data)
				if err != nil {
					t.Fatalf("pre sign (logn=%d): %v", logn, err)
				}
				if !bytes.Equal(dynSig, preSig) {
					t.Fatalf("bit-exact divergence (logn=%d, ctx=%d, mode=%d)", logn, ci, mode)
				}
				ok := Verify(vk, ctx, id, data, preSig)
				if logn < 9 {
					ok = VerifyWeak(vk, ctx, id, data, preSig)
				}
				if !ok {
					t.Fatalf("verify failed (logn=%d, ctx=%d, mode=%d)", logn, ci, mode)
				}
			}
		}
	}
}

func TestConformance_PersistentBytesExactFormula(t *testing.T) {
	for _, logn := range []uint{9, 10} {
		var seed [32]byte
		seed[0] = byte(logn)
		sk, _, err := KeyGen(logn, bytes.NewReader(seed[:]))
		if err != nil {
			t.Fatalf("KeyGen(%d): %v", logn, err)
		}
		ps, err := NewPrecomputedSigner(sk)
		if err != nil {
			t.Fatalf("NewPrecomputedSigner(%d): %v", logn, err)
		}

		n := 1 << logn
		f64Bytes := int(unsafe.Sizeof(f64_ZERO))
		// Closed-form theorem:
		//   sizeof(PrecomputedSigner)
		// + 4*n*sizeof(f64)                 [FFT basis b00, b01, b10, b11]
		// + (2*n - 1)*sizeof(ldlTree)       [full binary tree of depth logn]
		// + logn*n*sizeof(f64)              [sum_{d=0}^{logn-1} 2^d * (n/2^d) * sizeof(f64)]
		want := int(unsafe.Sizeof(PrecomputedSigner{})) +
			4*n*f64Bytes +
			(2*n-1)*int(unsafe.Sizeof(ldlTree{})) +
			int(logn)*n*f64Bytes

		if got := ps.PersistentBytes(); got != want {
			t.Fatalf("PersistentBytes(logn=%d) = %d, analytical theorem = %d", logn, got, want)
		}
	}
}

func FuzzFNDSAVerify(f *testing.F) {
	var seed [32]byte
	seed[0] = 0x11
	sk, vk, err := KeyGen(9, bytes.NewReader(seed[:]))
	if err != nil {
		f.Fatalf("KeyGen: %v", err)
	}
	msg := []byte("fuzz-seed-message")
	sig, err := Sign(nil, sk, DOMAIN_NONE, 0, msg)
	if err != nil {
		f.Fatalf("Sign: %v", err)
	}
	f.Add(vk, msg, sig)
	f.Add([]byte{}, []byte{}, []byte{})
	f.Add(vk, msg, sig[:len(sig)-1])

	f.Fuzz(func(t *testing.T, fuzzVK, fuzzMsg, fuzzSig []byte) {
		// Must never panic on arbitrary bytes.
		_ = Verify(fuzzVK, DOMAIN_NONE, 0, fuzzMsg, fuzzSig)
	})
}
