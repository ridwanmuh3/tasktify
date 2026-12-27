package fndsa

import (
	"testing"
	sha3 "golang.org/x/crypto/sha3"
)

func TestI8Encode(t *testing.T) {
	for logn := uint(2); logn <= 10; logn++ {
		n := 1 << logn
		t1 := make([]int8, n)
		t2 := make([]int8, n)
		b1 := make([]byte, n)
		for nbits := 3; nbits <= 8; nbits++ {
			// For n=4 we cannot tolerate an odd number of bits, it would
			// leave unused bits in the last byte.
			if (nbits & 1) != 0 {
				continue
			}
			// Generate random signed values of size nbits
			mv := byte((uint(1) << nbits) - 1)
			av := byte(1) << (nbits - 1)
			sh := sha3.NewShake256()
			sh.Write([]byte { byte(logn), byte(nbits) })
			for i := 0; i < n; i++ {
				var buf [1]byte
				sh.Read(buf[:])
				v := buf[0] & mv
				if v == 0 {
					v = 1
				}
				t1[i] = int8(v - av)
			}
			// Check an encode-decode process.
			var elen int
			if logn == 2 {
				elen = (nbits >> 1) << (logn - 2)
			} else {
				elen = nbits << (logn - 3)
			}
			x := trim_i8_encode(logn, t1, nbits, b1)
			if x != elen {
				t.Fatalf("ERR: wrong encoding size: %d (exp: %d)", x, elen)
			}
			x, err := trim_i8_decode(logn, b1, t2, nbits)
			if err != nil {
				t.Fatalf("ERR: decode: %v", err)
			}
			if x != elen {
				t.Fatalf("ERR: wrong decoded size: %d (exp: %d)", x, len(b1))
			}
			for i := 0; i < n; i++ {
				if t1[i] != t2[i] {
					t.Fatalf("ERR: enc/dec: off=%d, val: %d vs %d",
						i, t1[i], t2[i])
				}
			}
			// Check that -2^(nbits-1) is properly rejected.
			for r := 0; r < n; r++ {
				j := r * nbits
				trim_i8_encode(logn, t1, nbits, b1)
				for k := 0; k < (nbits - 1); k++ {
					b1[j >> 3] &= ^(byte(1) << (j & 7))
					j++
				}
				b1[j >> 3] |= byte(1) << (j & 7)
				x, err = trim_i8_decode(logn, b1, t2, nbits)
				if err == nil {
					t.Fatalf("ERR: decode should have failed (invalid value)")
				}
			}
		}
	}
}

func TestModqEncode(t *testing.T) {
	for logn := uint(2); logn <= 10; logn++ {
		n := 1 << logn
		t1 := make([]uint16, n)
		t2 := make([]uint16, n)
		b1 := make([]byte, 7 << (logn - 2))
		for r := 0; r < 64; r++ {
			// Generate random values in [0,q].
			sh := sha3.NewShake256()
			sh.Write([]byte { byte(logn), byte(r) })
			for i := 0; i < n; i++ {
				var buf [2]byte
				sh.Read(buf[:])
				t1[i] = (uint16(buf[0]) | (uint16(buf[1]) << 8)) % 12289
			}
			// Check an encode-decode process.
			x := modq_encode(logn, t1, b1)
			if x != len(b1) {
				t.Fatalf("ERR: wrong encoding size: %d (exp: %d)", x, len(b1))
			}
			x, err := modq_decode(logn, b1, t2)
			if err != nil {
				t.Fatalf("ERR: decode: %v", err)
			}
			if x != len(b1) {
				t.Fatalf("ERR: wrong decoded size: %d (exp: %d)", x, len(b1))
			}
			for i := 0; i < n; i++ {
				if t1[i] != t2[i] {
					t.Fatalf("ERR: enc/dec: off=%d, val: %d vs %d",
						i, t1[i], t2[i])
				}
			}
			// Check that values not lower than 12289 cannot be decoded.
			j := (r & (n - 1)) * 14
			for k := 0; k < 14; k++ {
				off := (j + k) >> 3
				m := byte(1) << ((j + k) & 7)
				if ((12289 >> k) & 1) == 0 {
					b1[off] &= ^m
				} else {
					b1[off] |= m
				}
			}
			x, err = modq_decode(logn, b1, t2)
			if err == nil {
				t.Fatalf("ERR: value overflow not detected (r=%d)", r)
			}
		}
	}
}

func TestCompEncode(t *testing.T) {
	for logn := uint(2); logn <= 10; logn++ {
		n := 1 << logn
		t1 := make([]int16, n)
		t2 := make([]int16, n)
		blen := (n << 1) - (n >> 3) + 5
		b1 := make([]byte, blen)
		b2 := make([]byte, blen)
		for r := 0; r < 64; r++ {
			// Generate random values in [-B_INF,+B_INF
			sh := sha3.NewShake256()
			sh.Write([]byte { byte(logn), byte(r) })
			for i := 0; i < n; i++ {
				var buf [2]byte
				sh.Read(buf[:])
				v := int32(buf[0]) | (int32(buf[1]) << 8)
				t1[i] = int16((v % (2 * b_inf + 1)) - b_inf)
			}
			// Check an encode-decode process.
			if !comp_encode(logn, t1, b1) {
				t.Fatalf("ERR: encoding failed (1)")
			}
			err := comp_decode(logn, b1, t2)
			if err != nil {
				t.Fatalf("ERR: decode (1): %v", err)
			}
			for i := 0; i < n; i++ {
				if t1[i] != t2[i] {
					t.Fatalf("ERR: enc/dec (1): off=%d, val: %d vs %d",
						i, t1[i], t2[i])
				}
			}
			// Check that decoding still works if we remove trailing bytes
			// of value 0.
			k := len(b1)
			for (k > 0) && (b1[k - 1] == 0) {
				k--
			}
			err = comp_decode(logn, b1[0:k], t2)
			if err != nil {
				t.Fatalf("ERR: decode (2): %v", err)
			}
			for i := 0; i < n; i++ {
				if t1[i] != t2[i] {
					t.Fatalf("ERR: enc/dec (2): off=%d, val: %d vs %d",
						i, t1[i], t2[i])
				}
			}
			// Check that padding bits are properly checked to be zero.
			g := 8
			for (b1[k - 1] & (byte(1) << (g - 1))) == 0 {
				g--
			}
			for j := g; j < 32; j ++ {
				m := byte(1) << (j & 7)
				off := (k - 1) + (j >> 3)
				b1[off] ^= m
				if comp_decode(logn, b1[0:(k + 3)], t2) == nil {
					t.Fatalf("ERR: padding check (g=%d, j=%d)", g, j)
				}
				b1[off] ^= m
			}
			// Check that out-of-range values are properly rejected for
			// both encoding and decoding. We work with the value at offset s.
			s := r & (n - 1)

			t1[s] = 836
			if !comp_encode(logn, t1, b1) {
				t.Fatalf("ERR: encoding failed (2)")
			}
			t1[s] = 837
			if !comp_encode(logn, t1, b2) {
				t.Fatalf("ERR: encoding failed (3)")
			}
			pos := uint(0)
			val := byte(0)
			for {
				val = b1[pos] ^ b2[pos]
				if val != 0 {
					break
				}
				pos++
			}

			// +840 and -840 should encode and decode properly.
			// +841 and -841 should neither encode nor decode.
			t1[s] = 841
			if comp_encode(logn, t1, b1) {
				t.Fatalf("ERR: encoding +B_INF should have failed")
			}
			t1[s] = -841
			if comp_encode(logn, t1, b1) {
				t.Fatalf("ERR: encoding -B_INF should have failed")
			}

			t1[s] = 840
			if !comp_encode(logn, t1, b1) {
				t.Fatalf("ERR: encoding failed (4)")
			}
			err = comp_decode(logn, b1, t2)
			if err != nil {
				t.Fatalf("ERR: decode (3): %v", err)
			}
			for i := 0; i < n; i++ {
				if t1[i] != t2[i] {
					t.Fatalf("ERR: enc/dec (3): off=%d, val: %d vs %d",
						i, t1[i], t2[i])
				}
			}
			b1[pos] ^= val
			if comp_decode(logn, b1, t2) == nil {
				t.Fatalf("ERR: decoding +B_INF should have failed")
			}

			t1[s] = -840
			if !comp_encode(logn, t1, b1) {
				t.Fatalf("ERR: encoding failed (5)")
			}
			err = comp_decode(logn, b1, t2)
			if err != nil {
				t.Fatalf("ERR: decode (4): %v", err)
			}
			for i := 0; i < n; i++ {
				if t1[i] != t2[i] {
					t.Fatalf("ERR: enc/dec (4): off=%d, val: %d vs %d",
						i, t1[i], t2[i])
				}
			}
			b1[pos] ^= val
			if comp_decode(logn, b1, t2) == nil {
				t.Fatalf("ERR: decoding -B_INF should have failed")
			}

			// -0 should not be accepted upon decoding.
			t1[s] = 1
			if !comp_encode(logn, t1, b1) {
				t.Fatalf("ERR: encoding failed (5)")
			}
			t1[s] = -1
			if !comp_encode(logn, t1, b2) {
				t.Fatalf("ERR: encoding failed (6)")
			}
			pos = uint(0)
			val = byte(0)
			for {
				val = b1[pos] ^ b2[pos]
				if val != 0 {
					break
				}
				pos++
			}
			t1[s] = 0
			if !comp_encode(logn, t1, b1) {
				t.Fatalf("ERR: encoding failed (6)")
			}
			b1[pos] ^= val
			if comp_decode(logn, b1, t2) == nil {
				t.Fatalf("ERR: decoding -0 should have failed")
			}
		}
	}
}
