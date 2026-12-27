package jwtutils

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ridwanmuh3/tasktify/pkg/fndsa"
	jwtlib "github.com/ridwanmuh3/tasktify/pkg/jwt"
)

func newSecurityTestJWT(t *testing.T) (JwtUtil, *jwtlib.SigningMethodFNDSAPrecomputed) {
	util, method, _ := newSecurityTestJWTAudience(t, "")
	return util, method
}

func newSecurityTestJWTAudience(t *testing.T, audience string) (JwtUtil, *jwtlib.SigningMethodFNDSAPrecomputed, []byte) {
	t.Helper()
	skey, vkey, err := fndsa.KeyGen(9, nil)
	if err != nil {
		t.Fatalf("keygen failed: %v", err)
	}
	signer, err := fndsa.NewPrecomputedSigner(skey)
	if err != nil {
		t.Fatalf("precompute failed: %v", err)
	}
	method := &jwtlib.SigningMethodFNDSAPrecomputed{Name: jwtlib.AlgFNDSA512}
	method.SetPrecomputedSigner(signer)
	util := NewMultiAlgJwtUtil("tasktify", audience, 60, "FN-DSA-Precomputed-512", map[string]*AlgConfig{
		"FN-DSA-Precomputed-512": {
			Method:    method,
			SignKey:   nil,
			VerifyKey: vkey,
		},
	})
	return util, method, vkey
}

func baseSecurityClaims(tokenUse string) JWTClaims {
	now := time.Now()
	userID := uuid.New()
	return JWTClaims{
		UserID:   userID,
		Email:    "security@example.test",
		TokenUse: tokenUse,
		RegisteredClaims: jwtlib.RegisteredClaims{
			ID:        uuid.NewString(),
			Subject:   userID.String(),
			IssuedAt:  jwtlib.NewNumericDate(now),
			ExpiresAt: jwtlib.NewNumericDate(now.Add(time.Hour)),
			Issuer:    "tasktify",
		},
	}
}

func signSecurityClaims(
	t *testing.T,
	method *jwtlib.SigningMethodFNDSAPrecomputed,
	claims JWTClaims,
	header map[string]any,
) string {
	t.Helper()
	token := jwtlib.NewWithClaims(method, claims)
	token.Header["typ"] = TokenTypeForUse(claims.TokenUse)
	for k, v := range header {
		token.Header[k] = v
	}
	tokenString, err := token.SignedString(nil)
	if err != nil {
		t.Fatalf("sign token failed: %v", err)
	}
	return tokenString
}

func TestJWTUtilsRejectsSignedInvalidClaims(t *testing.T) {
	util, method := newSecurityTestJWT(t)

	tests := []struct {
		name   string
		mutate func(*JWTClaims)
	}{
		{
			name: "invalid issuer",
			mutate: func(claims *JWTClaims) {
				claims.Issuer = "evil-issuer"
			},
		},
		{
			name: "missing issuer",
			mutate: func(claims *JWTClaims) {
				claims.Issuer = ""
			},
		},
		{
			name: "empty subject",
			mutate: func(claims *JWTClaims) {
				claims.Subject = ""
			},
		},
		{
			name: "subject does not match user_id",
			mutate: func(claims *JWTClaims) {
				claims.Subject = uuid.NewString()
			},
		},
		{
			name: "nbf in future",
			mutate: func(claims *JWTClaims) {
				claims.NotBefore = jwtlib.NewNumericDate(time.Now().Add(time.Hour))
			},
		},
		{
			name: "iat in future",
			mutate: func(claims *JWTClaims) {
				claims.IssuedAt = jwtlib.NewNumericDate(time.Now().Add(time.Hour))
			},
		},
		{
			name: "invalid token_use",
			mutate: func(claims *JWTClaims) {
				claims.TokenUse = "id"
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			claims := baseSecurityClaims(TokenUseAccess)
			tc.mutate(&claims)
			token := signSecurityClaims(t, method, claims, nil)
			if _, err := util.Parse(token); err == nil {
				t.Fatal("invalid signed token accepted")
			}
		})
	}
}

func TestJWTUtilsRejectsUnsupportedJOSEHeaders(t *testing.T) {
	util, method := newSecurityTestJWT(t)

	tests := []struct {
		name   string
		header map[string]any
	}{
		{name: "unknown kid", header: map[string]any{"kid": "unknown-key"}},
		{name: "kid path traversal", header: map[string]any{"kid": "../../private.pem"}},
		{name: "invalid crit", header: map[string]any{"crit": []string{"exp"}}},
		{name: "altered typ", header: map[string]any{"typ": "JWT"}},
		{name: "token type confusion", header: map[string]any{"typ": TokenTypeRefresh}},
		{name: "algorithm case variation", header: map[string]any{"alg": "fn-dsa-512"}},
		// RFC 8725 §3.10: headers that carry or reference a public key.
		{name: "jku header", header: map[string]any{"jku": "https://evil.example/keys"}},
		{name: "jwk header", header: map[string]any{"jwk": map[string]any{"kty": "oct", "k": "AAAA"}}},
		{name: "x5u header", header: map[string]any{"x5u": "https://evil.example/cert"}},
		{name: "x5c header", header: map[string]any{"x5c": []string{"MIIB"}}},
		{name: "x5t header", header: map[string]any{"x5t": "thumbprint"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			claims := baseSecurityClaims(TokenUseAccess)
			token := signSecurityClaims(t, method, claims, tc.header)
			if _, err := util.Parse(token); err == nil {
				t.Fatal("token with unsupported header accepted")
			}
		})
	}
}

func TestJWTUtilsRejectsOversizedCompactToken(t *testing.T) {
	util, _ := newSecurityTestJWT(t)
	if _, err := util.Parse(strings.Repeat("a", maxJWTCompactBytes+1)); err == nil {
		t.Fatal("oversized token accepted")
	}
}

// TestJWTUtilsValidatesAudience covers RFC 8725 §3.9: when an audience is
// configured, the correct aud passes while a wrong or missing aud is rejected.
func TestJWTUtilsValidatesAudience(t *testing.T) {
	const aud = "tasktify-api"
	util, method, _ := newSecurityTestJWTAudience(t, aud)

	cases := []struct {
		name       string
		audience   jwtlib.ClaimStrings
		wantReject bool
	}{
		{name: "correct audience", audience: jwtlib.ClaimStrings{aud}, wantReject: false},
		{name: "wrong audience", audience: jwtlib.ClaimStrings{"other-service"}, wantReject: true},
		{name: "missing audience", audience: nil, wantReject: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claims := baseSecurityClaims(TokenUseAccess)
			claims.Audience = tc.audience
			_, err := util.Parse(signSecurityClaims(t, method, claims, nil))
			if tc.wantReject && err == nil {
				t.Fatal("token with invalid audience accepted")
			}
			if !tc.wantReject && err != nil {
				t.Fatalf("token with correct audience rejected: %v", err)
			}
		})
	}
}

// TestJWTUtilsIssuesConfiguredAudience covers the sign side: a token issued by
// Sign() carries the configured aud and round-trips through Parse().
func TestJWTUtilsIssuesConfiguredAudience(t *testing.T) {
	util, _, _ := newSecurityTestJWTAudience(t, "tasktify-api")
	token, err := util.Sign(&JWTPayload{
		UserID:   uuid.New(),
		Email:    "issuer@example.test",
		TokenUse: TokenUseAccess,
	})
	if err != nil {
		t.Fatalf("sign failed: %v", err)
	}
	if _, err := util.Parse(token); err != nil {
		t.Fatalf("self-issued token with audience rejected: %v", err)
	}
}

func TestConformance_RejectsMissingExpAndEmptyJTI(t *testing.T) {
	util, method := newSecurityTestJWT(t)

	t.Run("missing exp rejected", func(t *testing.T) {
		claims := baseSecurityClaims(TokenUseAccess)
		claims.ExpiresAt = nil
		token := signSecurityClaims(t, method, claims, nil)
		if _, err := util.Parse(token); err == nil {
			t.Fatal("signed token without exp claim was accepted")
		}
	})

	t.Run("empty jti rejected", func(t *testing.T) {
		claims := baseSecurityClaims(TokenUseAccess)
		claims.ID = ""
		token := signSecurityClaims(t, method, claims, nil)
		if _, err := util.Parse(token); err == nil {
			t.Fatal("signed token without jti claim was accepted")
		}
	})
}

func TestConformance_RejectsNonCanonicalBase64URL(t *testing.T) {
	util, _ := newSecurityTestJWT(t)
	validToken, err := util.Sign(&JWTPayload{
		UserID:   uuid.New(),
		Email:    "strict@example.test",
		TokenUse: TokenUseAccess,
	})
	if err != nil {
		t.Fatalf("sign failed: %v", err)
	}
	parts := strings.Split(validToken, ".")
	// Flip a trailing non-canonical bit on a segment whose length mod 4 != 0.
	// WithStrictDecoding must reject non-zero trailing bits (RFC 4648 §3.5).
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	mutated := false
	for idx := 0; idx < 2; idx++ {
		if len(parts[idx])%4 == 0 {
			continue
		}
		last := parts[idx][len(parts[idx])-1]
		pos := strings.IndexByte(alphabet, last)
		if pos < 0 {
			continue
		}
		altPos := pos ^ 1 // flips LSB trailing bit
		parts[idx] = parts[idx][:len(parts[idx])-1] + string(alphabet[altPos])
		mutated = true
		break
	}
	if !mutated {
		t.Skip("header and payload both aligned to 4-char boundary")
	}
	if _, err := util.Parse(strings.Join(parts, ".")); err == nil {
		t.Fatal("non-canonical base64url segment accepted")
	}
}

func TestConformance_DeterministicHeaderAlgResolution(t *testing.T) {
	skey, vkey, err := fndsa.KeyGen(9, nil)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	signer, err := fndsa.NewPrecomputedSigner(skey)
	if err != nil {
		t.Fatalf("precompute: %v", err)
	}
	preMethod := &jwtlib.SigningMethodFNDSAPrecomputed{Name: jwtlib.AlgFNDSA512}
	preMethod.SetPrecomputedSigner(signer)

	util := NewMultiAlgJwtUtil("tasktify", "", 60, "FN-DSA-Precomputed-512", map[string]*AlgConfig{
		"FN-DSA-512":             {Method: jwtlib.SigningMethodFN512, SignKey: skey, VerifyKey: vkey},
		"FN-DSA-Precomputed-512": {Method: preMethod, SignKey: nil, VerifyKey: vkey},
	}).(*multiAlgJwtUtil)

	for i := 0; i < 100; i++ {
		cfg, ok := util.configForHeaderAlg(jwtlib.AlgFNDSA512)
		if !ok || cfg.Method != preMethod {
			t.Fatalf("iter %d: expected deterministic defaultAlg selection (precomputed), got %T", i, cfg.Method)
		}
	}
}
