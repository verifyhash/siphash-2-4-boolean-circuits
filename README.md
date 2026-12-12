# SipHash Boolean Circuits: SipHash-2-4 (11,945 Gates, 1,953 ANDs, AD=90), SipHash-1-3, SipHash-2-4-128 & SipRound

Eighteen verified straight-line Boolean circuits strictly over the 2-input gate basis `{AND, XOR, XNOR}` (**zero `NOT` gates, zero constant-`1` wire, zero dead gates**) implementing the **SipHash** keyed pseudorandom function / MAC family (Jean-Philippe Aumasson & Daniel J. Bernstein, INDOCRYPT 2012):

- **SipHash-2-4 Msg64 (`192 -> 64`, 8-byte message, 8 rounds):** 128-bit key + 64-bit message -> 64-bit tag — from **`11,945` gates (`1,953` ANDs)** through balanced Brent-Kung (`16,883`g, `AD = 145`) and Shifted-Sklansky (`AD = 96`) down to **`AD = 90`** (both compact `30,173`g / `16,349`A and minimum-GD `37,929`g / `GD = 179`).
- **SipHash-2-4 Msg128 (`256 -> 64`, 16-byte message, 10 rounds):** 128-bit key + 128-bit message -> 64-bit tag — from **`15,097` gates (`2,457` ANDs)** down to **`AD = 112` (`GD = 222`)**.
- **SipHash-1-3 Msg64 (`192 -> 64`, 8-byte message, 5 rounds):** Fast keyed hash variant (Rust `HashMap` / Python 3.11+ default) — from **`7,409` gates (`1,197` ANDs)** down to **`AD = 57` (`GD = 114`)**.
- **SipHash-2-4-128 Msg64 (`192 -> 128`, 8-byte message, 12 rounds):** Official 128-bit MAC output variant (`v1 ^= 0xee`, `v2 ^= 0xee`, `v1 ^= 0xdd`) — from **`18,063` gates (`2,961` ANDs)** down to **`AD = 135` (`GD = 266`)**.
- **SipRound State256 (`256 -> 256`, 1 round):** General 4×64-bit SipRound ARX permutation strictly over **`{AND, XOR}` (`0` XNOR, `0` NOT)** — from **`1,512` gates (`252` ANDs)** down to **`AD = 12` (`GD = 25`)**.

## Complete Circuit Table (`0` NOT, `0` dead gates)

All metrics below are generated programmatically from `circuits/index.json`:

| Circuit | I/O Bits | Total Gates | AND | XOR | XNOR | NOT | Gate Depth | AND-Depth | Notes |
| --- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| *Unoptimized 32-addition ripple decomposition (SipHash-2-4 Msg64)* | `192 -> 64` | — | **2,016** | — | — | — | — | — | Exact `32 × 63` ANDs for 8 full SipRounds without final-round cancellation |
| **`siphash_2_4_msg64_min_gate`** | `192 -> 64` | **11,945** | **1,953** | 9,743 | 249 | **0** | **1,287** | **420** | Smallest gate & AND count (`-63` ANDs vs `32 × 63 = 2,016` via final-round `v0 += v3` cancellation; `+3` gates over zero-constant `11,942`) |
| **`siphash_2_4_msg64_balanced_bk`** | `192 -> 64` | **16,883** | **7,099** | 9,601 | 183 | **0** | **264** | **145** | Brent-Kung prefix adders (`4.88x` lower GD, `2.90x` lower AD vs `min_gate`) |
| **`siphash_2_4_msg64_shifted_sklansky`** | `192 -> 64` | **24,073** | **11,873** | 12,020 | 180 | **0** | **211** | **96** | Offset-1 Shifted-Sklansky prefix adders (`16 × 6.00 = 96` AD, matches uniform degree bound `ceil(log2(64)) = 6`) |
| **`siphash_2_4_msg64_min_ad_compact`** | `192 -> 64` | **30,173** | **16,349** | 13,633 | 191 | **0** | **231** | **90** | Compact `AD = 90` (`5.625 AD/half-round`, `23.6%` fewer ANDs than `min_ad`) |
| **`siphash_2_4_msg64_min_ad`** | `192 -> 64` | **37,929** | **21,394** | 16,342 | 193 | **0** | **179** | **90** | Lowest `(AD, GD)` in this release (`5.625 AD/half-round`, `7.19x` lower GD & `4.67x` lower AD vs `min_gate`) |
| **`siphash_2_4_msg128_min_gate`** | `256 -> 64` | **15,097** | **2,457** | 12,391 | 249 | **0** | **1,599** | **522** | 16-byte message, 10 rounds (`-63` ANDs vs `40 × 63 = 2,520` via final-round cancellation) |
| **`siphash_2_4_msg128_shifted_sklansky`** | `256 -> 64` | **30,321** | **14,937** | 15,204 | 180 | **0** | **264** | **120** | Offset-1 Shifted-Sklansky (`20 × 6.00 = 120` AD) |
| **`siphash_2_4_msg128_min_ad`** | `256 -> 64` | **47,500** | **26,768** | 20,539 | 193 | **0** | **222** | **112** | Arrival-time interval-DP (`5.60 AD/half-round`, `-8` AD vs uniform bound `120`) |
| **`siphash_1_3_msg64_min_gate`** | `192 -> 64` | **7,409** | **1,197** | 5,963 | 249 | **0** | **819** | **267** | 5 rounds (`-63` ANDs vs `20 × 63 = 1,260`; Rust `HashMap` / Python 3.11+ default variant) |
| **`siphash_1_3_msg64_shifted_sklansky`** | `192 -> 64` | **14,893** | **7,277** | 7,436 | 180 | **0** | **133** | **60** | Offset-1 Shifted-Sklansky (`10 × 6.00 = 60` AD) |
| **`siphash_1_3_msg64_min_ad`** | `192 -> 64` | **23,577** | **13,228** | 10,156 | 193 | **0** | **114** | **57** | Arrival-time interval-DP (`5.70 AD/half-round`, `-3` AD vs uniform bound `60`) |
| **`siphash_2_4_128_msg64_min_gate`** | `192 -> 128` | **18,063** | **2,961** | 14,841 | 261 | **0** | **1,911** | **624** | 12 rounds, 128-bit tag (`-63` ANDs vs `48 × 63 = 3,024` + `122`-XOR `out_lo` cross-round CSE) |
| **`siphash_2_4_128_msg64_shifted_sklansky`** | `192 -> 128` | **36,387** | **18,001** | 18,194 | 192 | **0** | **315** | **144** | Offset-1 Shifted-Sklansky (`24 × 6.00 = 144` AD) |
| **`siphash_2_4_128_msg64_min_ad`** | `192 -> 128` | **56,963** | **32,154** | 24,606 | 203 | **0** | **266** | **135** | Arrival-time interval-DP (`5.625 AD/half-round`, `-9` AD vs uniform bound `144`) |
| **`sipround_state256_min_gate`** | `256 -> 256` | **1,512** | **252** | 1,260 | 0 | **0** | **286** | **95** | Pure `{AND, XOR}` single SipRound (`4 × 63 = 252` ANDs, `0` XNOR, `0` NOT) |
| **`sipround_state256_balanced_bk`** | `256 -> 256` | **2,136** | **916** | 1,220 | 0 | **0** | **41** | **21** | Pure `{AND, XOR}` Brent-Kung single SipRound (`0` XNOR, `0` NOT) |
| **`sipround_state256_shifted_sklansky`** | `256 -> 256` | **3,060** | **1,532** | 1,528 | 0 | **0** | **28** | **12** | Pure `{AND, XOR}` offset-1 Shifted-Sklansky (`2 × 6 = 12` AD, `0` XNOR, `0` NOT) |
| **`sipround_state256_min_ad`** | `256 -> 256` | **5,311** | **3,078** | 2,233 | 0 | **0** | **25** | **12** | Pure `{AND, XOR}` arrival-time interval-DP (`GD = 25`, `AD = 12`, `-3` GD vs Shifted-Sklansky, `0` XNOR, `0` NOT) |

> **Scope and prior-art note:** Neither the NIST Circuit Complexity Project (`usnistgov/Circuits`) nor the University of Bristol MPC-Circuits archive (`Bristol Fashion`) publishes a SipHash Boolean circuit benchmark. Comparisons above are therefore stated strictly against the unoptimized `63`-AND-per-addition ripple decomposition (`32 × 63 = 2,016` ANDs for 8-round SipHash-2-4 Msg64; `40 × 63 = 2,520` for Msg128; `20 × 63 = 1,260` for SipHash-1-3; `48 × 63 = 3,024` for SipHash-2-4-128) and across the Pareto frontier inside this release. No claim of proven global gate-count or depth optimality is made.

## Algebraic Constructions

1. **Final-Round Half-Addition Cancellation & Half-Word Symmetry (`-63` ANDs, `-474` total gates in `min_gate`):**
   In the final SipRound of any SipHash-$c$-$d$ evaluation, let $(v_0^{(1)}, v_1^{(1)}, v_2^{(1)}, v_3^{(1)})$ denote the state after Half-Round 1 (`v0 += v1; v1 = ROTL(v1,13) ^ v0; v0 = ROTL(v0,32); v2 += v3; v3 = ROTL(v3,16) ^ v2`). Half-Round 2 computes $v_0^{(2)} = v_0^{(1)} + v_3^{(1)}$, $v_3^{(2)} = \mathrm{ROTL}_{64}(v_3^{(1)}, 21) \oplus v_0^{(2)}$, $v_2' = v_2^{(1)} + v_1^{(1)}$, $v_1^{(2)} = \mathrm{ROTL}_{64}(v_1^{(1)}, 17) \oplus v_2'$, and $v_2^{(2)} = \mathrm{ROTL}_{64}(v_2', 32)$. Substituting into the final tag $y = v_0^{(2)} \oplus v_1^{(2)} \oplus v_2^{(2)} \oplus v_3^{(2)}$ yields:
   $$y = \mathrm{ROTL}_{64}(v_3^{(1)}, 21) \oplus \mathrm{ROTL}_{64}(v_1^{(1)}, 17) \oplus \bigl(v_2' \oplus \mathrm{ROTL}_{64}(v_2', 32)\bigr).$$
   The entire final addition $v_0^{(1)} + v_3^{(1)}$ and both subsequent 64-bit XORs cancel identically (`-63` ANDs in `min_gate`, reducing 8-round `Msg64` from `32 × 63 = 2,016` to **`1,953` ANDs**; 10-round `Msg128` from `2,520` to **`2,457` ANDs**; 5-round `SipHash-1-3` from `1,260` to **`1,197` ANDs**; 12-round `SipHash-2-4-128` from `3,024` to **`2,961` ANDs**). Moreover, $v_2' \oplus \mathrm{ROTL}_{64}(v_2', 32)$ has identical low and high 32-bit halves (`w_j = v2'[j] ^ v2'[j+32]` for $j \in [0, 31]$), halving that 64-bit XOR to **`32` XOR gates** (`-32` XORs on every 64-bit tag and on `h1` of `SipHash-2-4-128`). For `h0` of `SipHash-2-4-128`, associating `h0 = (v0 ^ v1) ^ (v2 ^ v3)` shares all `64` `v2 ^ v3` gates and `64 - popcount(0xdd) = 58` `v0 ^ v1` gates (`122` XORs total) directly with the first half-round additions of Round 9! In `shifted_sklansky` and `min_ad`, arrival-ordered 3-way association of `u[j] ^ v2'[j] ^ v2'[j+32]` instead trims final-stage gate depth.
2. **Direct Positive-Polarity `PosDAG` Materialization (`0` NOT, `0` Constant-`1` Wire):**
   Every `XOR` of two wires with odd combined polarity is materialized directly as a positive-polarity `XNOR` gate rather than carrying a deferred inversion bit across prefix trees, while constant-XOR injections (`IV[0..3]`, length-padding block `0x08<<56` / `0x10<<56`, finalization `0xff` / `0xdd` / `0xee`) fold into polarities and linear-gate flips (`XOR <-> XNOR`). Across all 8 rounds of `SipHash-2-4 Msg64` (`min_gate`), absorbing all 256 IV bits, the 64-bit padding word, and `0xff` adds only **`+3` gates** (`11,945` vs zero-constant `11,942`), while avoiding `~2,800`–`4,300` duplicate `XNOR` gates in parallel-prefix circuits.
3. **Offset-1 Shifted-Sklansky 64-Bit Prefix Adders (`6.00 AD/half-round`):**
   Shifting Sklansky block boundaries by `+1` (`[0]`, `[1..2]`, `[3..6]`, `[7..14]`, `[15..30]`, `[31..62]`) aligns propagate-group degree $2^k$ with generate-group degree $2^k$ so carry $c_{63} = G_{62:0}$ (algebraic degree $64 = 2^6$) completes in exact `AD = 6` (`16 × 6 = 96` AD for `SipHash-2-4 Msg64`, `120` for `Msg128`, `60` for `SipHash-1-3`, `144` for `SipHash-2-4-128`, `12` for `SipRound`), saving `1 AD/half-round` over standard bit-0-aligned 64-bit Sklansky (`AD = 7`).
4. **Arrival-Time-Aware Exact `O(63^3)` Interval-DP Prefix Compression (`5.50 AD/half-round` asymptotically, `AD = 90`):**
   SipRound's `ROTL64(..., 32)` half-word swaps place the early lower 32 bits of `v0` and `v2` into the upper half (`32..63`) of the next half-round's addition while the late upper 32 bits wrap into `0..31`. An exact `O(63^3)` interval dynamic program over all split points `m in [l, r-1]` precomputes upper-half `(G, P)` groups while late wrapped low bits arrive, advancing every steady-state SipRound by **`11` AND-depth (`5.50 AD/addition`)** instead of `12` (`6.00 AD/addition`) — achieving **`AD = 90`** on `SipHash-2-4 Msg64` (`-6` AD vs uniform bound `96`), **`AD = 112`** on `Msg128` (`-8` AD vs `120`), **`AD = 57`** on `SipHash-1-3` (`-3` AD vs `60`), and **`AD = 135`** on `SipHash-2-4-128` (`-9` AD vs `144`). Allowing GD slack among AD-optimal splits (`min_ad_compact`) preserves exact `AD = 90` while cutting `5,045` ANDs (`16,349` vs `21,394`) and `7,756` total gates.

## Specification & Bit-Order Convention

- **Initialization constants:** `v0 = k0 ^ 0x736f6d6570736575`, `v1 = k1 ^ 0x646f72616e646f6d` (`^ 0xee` for `SipHash-2-4-128`), `v2 = k0 ^ 0x6c7967656e657261`, `v3 = k1 ^ 0x7465646279746573`.
- **SipHash input wiring (`k1:k128`, `m1:m64` / `m1:m128`):** Word-by-word LSB-first little-endian 64-bit words (`k1..k64 = k0`, `k65..k128 = k1`, `m1..m64 = m0`, and `m65..m128 = m1` for 16-byte messages). The final padded block `(len(msg) & 0xff) << 56` (`0x08 << 56` for 8-byte, `0x10 << 56` for 16-byte) and finalization masks (`0xff` for 64-bit tags; `v1 ^= 0xee`, `v2 ^= 0xee`, `v1 ^= 0xdd` for 128-bit tags) are algebraically folded.
- **SipRound input wiring (`x1:x256`):** General 4 little-endian 64-bit state words `(v0, v1, v2, v3)`, LSB-first per word.
- **Output wiring (`y1:y64` / `y1:y128` / `y1:y256`):** Little-endian 64-bit tag word `h0` (or `[h0, h1]` for `SipHash-2-4-128`, or `[v0, v1, v2, v3]` for `SipRound`), LSB-first per word.

## Verification & Reproducibility

Every circuit is verified by the bundled zero-dependency Python verifier against official Aumasson–Bernstein (2012) `vectors_sip64` KATs (`L = 0, 1, 4, 7, 8, 15, 16`), OpenSSL-confirmed `SipHash-1-3` and `SipHash-2-4-128` KATs, `256` bitsliced vectors (including cross-mode equivalence across all Pareto points), exact gate/depth/dead-gate tallies, filename/index SHA-256 parity, and a last-gate must-fail mutation control:

```bash
sha256sum -c SHA256SUMS
python3 verify_siphash_circuits.py
```

## References

- **J.-P. Aumasson & D. J. Bernstein** (2012), *SipHash: A Fast Short-Input PRF*, Progress in Cryptology — INDOCRYPT 2012, LNCS 7668, pp. 489–508, Springer.
- **J. Boyar, R. Peralta, & D. Pochuev** (2000), *On the multiplicative complexity of Boolean functions over the basis $(\wedge, \oplus, 1)$*, Theoretical Computer Science, 235(1):43–57.
- **J. Sklansky** (1960), *Conditional-Sum Addition Logic*, IRE Transactions on Electronic Computers, EC-9(2):226–231.
- **R. P. Brent & H. T. Kung** (1982), *A Regular Layout for Parallel Adders*, IEEE Transactions on Computers, C-31(3):260–264.
- **N. P. Smart et al.**, *Bristol Fashion MPC Circuits*; **NIST Circuit Complexity Project** (`usnistgov/Circuits`).

## License

MIT License — see [LICENSE](LICENSE).
