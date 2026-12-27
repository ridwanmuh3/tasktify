# Formal Verification & Conformance Testing — Precomputed FN-DSA JWT Signer

Ringkasan artefak verifikasi formal dan conformance test untuk mendukung validitas ilmiah paper performa **Precomputed LDL-Tree FN-DSA-512 pada JWT Microservices**.

---

## 1. Formal Verification (Machine-Checked)

| Proses | Properti / Teorema | Metode & Artefak | Status |
|---|---|---|---|
| **Precomputation Gram & Basis FFT** | **Teorema 1**: $G = B B^*$ Hermitian dengan diagonal real, bergantung hanya pada kunci privat $sk$ (invarian terhadap pesan, nonce, counter) | Verifikasi simbolik SymPy — [`formal/verify_ldl_equivalence.py`](../formal/verify_ldl_equivalence.py) | Terverifikasi |
| **Faktorisasi LDL Base-Case (`logn=1`)** | **Teorema 2**: Rumus `buildLDLTree` & `ffsamp_fft_inner` memenuhi $G - L D L^* = 0$ eksak dan pembaruan Babai $x = t_0 + (t_1 - y) l_{10}$ identik | Verifikasi simbolik SymPy — [`formal/verify_ldl_equivalence.py`](../formal/verify_ldl_equivalence.py) | Terverifikasi |
| **Ekuivalensi Fungsional Precomputed vs Dinamis** | **Teorema 3**: Strong bisimulation urutan traversal kanan→kiri pada seluruh $\text{logn} \in \{1..10\}$ ($2n$ konsumsi PRNG, $n-1$ simpul $l_{10}$) $\implies \text{Sign}_{\text{pre}} \equiv \text{Sign}_{\text{dyn}}$ bit-exact | Induksi struktural + trace checker — [`formal/verify_ldl_equivalence.py`](../formal/verify_ldl_equivalence.py) | Terverifikasi |
| **Batas Memori Persisten Analitik** | **Teorema 4**: $M(\text{logn}) = S_{\text{signer}} + 4 \cdot 2^{\text{logn}} \cdot 8 + (2^{\text{logn}+1}-1)S_{\text{node}} + \text{logn}\cdot 2^{\text{logn}}\cdot 8$. Untuk $\text{logn}=9$: **110.752 B** (216 B header termasuk `hashedFG[40]` untuk hedged signing; 229.536 B untuk $\text{logn}=10$; deviasi 0 B terhadap `PersistentBytes()`) | Penjumlahan simbolik SymPy + cross-check artefak — [`formal/verify_norm_and_memory.py`](../formal/verify_norm_and_memory.py) | Terverifikasi |
| **Amortisasi Break-Even & Jensen** | **Teorema 5**: $N^* = T_{\text{build}} / (T_{\text{dyn}} - T_{\text{pre}})$; konveksitas $1/\Delta T$ menjelaskan $\mathbb{E}[T_{\text{build}}/\Delta T] \ge \mathbb{E}[T_{\text{build}}]/\mathbb{E}[\Delta T]$ (`2.42` vs `1.73`) | Analisis simbolik SymPy — [`formal/verify_norm_and_memory.py`](../formal/verify_norm_and_memory.py) | Terverifikasi |
| **Keamanan Aritmetika Overflow `Verify`** | **Teorema 6**: `norm1 <= ^norm2` $\iff$ `norm1 + norm2 <= 2^32 - 1` (menutup edge case `norm2 == 0` dari cek lama `norm1 < -norm2`) | Partisi batas & bukti aljabar — [`formal/verify_norm_and_memory.py`](../formal/verify_norm_and_memory.py) | Terverifikasi |
| **Konkurensi `PrecomputedSigner` & Routing Refresh** | 6 invarian safety: `NoWriteAfterReady`, `IsolatedScratchBuffers`, `NoSignBeforeReady`, `BitExactEquivalence`, `NoProfileDowngradeOnRefresh`, `NoAlgSwitchOnRefresh` | Spesifikasi TLA+ [`formal/PrecomputedSignerProtocol.tla`](../formal/PrecomputedSignerProtocol.tla) + exhaustive BFS model checker [`formal/verify_protocol_model.py`](../formal/verify_protocol_model.py) | Terverifikasi (0 pelanggaran) |

---

## 2. Conformance Tests

| Lapisan | Cakupan Conformance | Lokasi |
|---|---|---|
| **Primitif FN-DSA (`pornin/go-fn-dsa@28f1687b`)** | Ukuran eksak parameter FN-DSA-512 (897 / 1345 / 666 B) & FN-DSA-1024 (1793 / 2369 / 1280 B); header byte `0x0_`/`0x5_`/`0x3_`; KAT 90 vektor dinamis + 20 vektor precomputed + 300 keygen KAT + `codec_test` + `TestSignExtMu`; pemisahan Pure (`id=0`), HashFN-DSA (`id=SHA3-256` atas digest 32 B), dan external `mu` (`id=0xFFFFFFFF`, 64 B); fail-closed `Verify` pada `len(ctx) > 255`, hash invalid, & `len(mu) != 64`; cek $L_\infty$ (`b_inf=840`) + overflow `norm1 <= ^norm2`; kesetaraan bit-exact lintas `logn=2..10`; validasi rumus memori persisten; native Go fuzzing `FuzzFNDSAVerify` | [`backend/pkg/fndsa/conformance_test.go`](../backend/pkg/fndsa/conformance_test.go), [`backend/pkg/fndsa/fndsa_test.go`](../backend/pkg/fndsa/fndsa_test.go) |
| **JWS / JWT SigningMethod** | Interoperabilitas Pure FN-DSA (`id=0`) antara `SigningMethodFN512`, `SigningMethodFNDSAPrecomputed`, dan `fndsa.Verify` langsung; degree-binding `FN-DSA-512` menolak kunci/signature `FN-DSA-1024`; konsistensi sentinel error `jwt.ErrSignatureInvalid` | [`backend/pkg/jwt/fndsa_conformance_test.go`](../backend/pkg/jwt/fndsa_conformance_test.go) |
| **RFC 7515 / 7519 / 8725 Profile** | Penolakan token tanpa `exp` (`WithExpirationRequired`), penolakan `jti` kosong, penolakan Base64URL non-kanonik (`WithStrictDecoding`), resolusi deterministik `configForHeaderAlg`, penolakan header berbahaya (`crit`, `kid`, `jku`, `jwk`, `x5u`, `x5c`, `x5t`, `x5t#S256`), pemisahan `at+jwt` / `rt+jwt` | [`backend/pkg/utils/jwtutils/jwt_security_test.go`](../backend/pkg/utils/jwtutils/jwt_security_test.go) |

---

## 3. Perintah Reproduksi

```bash
# Formal verification (SymPy + TLA+ BFS model checker)
python3 formal/verify_ldl_equivalence.py
python3 formal/verify_norm_and_memory.py
python3 formal/verify_protocol_model.py

# 20-run paired statistical analysis (Wilcoxon + Holm-Bonferroni + Little's Law)
python3 scripts/multirun_stat_tests.py --out backend/benchmark-results/multirun_stats.json

# Validasi agregat 20 run & regenerasi figure
python3 scripts/generate_multirun_figures.py
python3 scripts/validate_multirun_data.py

# Conformance & KAT Go tests (dari backend/pkg)
cd backend/pkg && go test -race -count=1 ./fndsa ./jwt ./utils/jwtutils
```
