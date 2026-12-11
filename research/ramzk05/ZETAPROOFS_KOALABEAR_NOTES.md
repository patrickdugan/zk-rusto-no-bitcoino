# RAMZK-05 Mathematical Notes: Field-Native KoalaBear ZetaProofs

Date: 2026-12-11.

## 1. Common Bounded-Integer Relation & Field-Wrapping Obstruction

Let $A, B \in \mathbb{Z}^{n \times n}$ be private signed 16-bit integer matrices ($A_{i,k}, B_{k,j} \in [-2^{15}, 2^{15}-1]$, shifted to unsigned $u_A = A + 2^{15} J, u_B = B + 2^{15} J \in [0, 2^{16}-1]^{n \times n}$), and let $C = A \cdot B \in \mathbb{Z}^{n \times n}$ be the exact integer matrix product.

Unlike RAMZK-02/04's Ristretto255 prime order $L \approx 2^{252}$, the KoalaBear prime field has modulus:
$$P_{\text{KB}} = 2^{31} - 2^{24} + 1 = 2{,}130{,}706{,}433 \approx 2^{30.988}.$$
Because $|C_{i,j}| \le n \cdot 2^{30}$ (reaching $2^{32}$ at $n = 4$ and $2^{37}$ at $n = 128$), **even a single signed 16-bit product exceeds $P_{\text{KB}}/2 = 1{,}065{,}353{,}216$**. Therefore, naive modular verification $A \cdot B \equiv C \pmod{P_{\text{KB}}}$ is unsound against modular wrap attacks $C' = C + P_{\text{KB}} E_{0,0}$. All three field-native modes below enforce exact non-wrapping integer equality over $\mathbb{Z}$ and reject $C' = C + P_{\text{KB}} E_{0,0}$.

## 2. Shared Input Range, Hiding Commitment, and Fiat-Shamir Transcript Binding

All three modes (`direct`, `field`, `crt`) share an identical input front-end:
1. **Shared signed 16-bit range proof (`32 n^2` constraints):** Every entry of $u_A, u_B$ is decomposed into 16 Boolean wires, exposing free 8-bit linear limbs $u_A = A_0 + 2^8 A_1$ and $u_B = B_0 + 2^8 B_1$ ($A_0, A_1, B_0, B_1 \in [0, 255]^{n \times n}$) with zero extra constraints.
2. **Shared blinding-salted Poseidon2-16 commitment $\mathrm{Com}(A, B; \text{salt})$:** Fifteen 16-bit entries ($240$ bits) pack into eight 30-bit KoalaBear elements ($< 2^{30} < P_{\text{KB}}$) with zero packing constraints, prepended by an 8-element ($248$-bit) random blinding salt and hashed via Plonky3's `default_koalabear_poseidon2_16()` sponge (rate $8$, capacity $8 \approx 248$ bits $\Rightarrow 124$-bit collision resistance; $296$ constraints/permutation).
3. **Transcript challenges:** For `field` and `crt`, public Freivalds challenges are derived via Poseidon2-16 Fiat-Shamir from $(\text{domain}, n, \mathrm{Com}(A, B; \text{salt}), C)$ and verified independently by the verifier. Changing any bit of $(A, B)$ re-randomizes $\mathrm{Com}(A, B; \text{salt})$ and all challenges, preventing adaptive witness selection.

## 3. Exact Non-Wrapping Lifting Across All Three Modes

Write the signed-to-unsigned integer identity:
$$(u_A u_B)_{i,j} + 2n \cdot 2^{30} = \underbrace{(C_{i,j} + n \cdot 2^{30})}_{C_{\text{shift}}[i,j] \in [0, 2n \cdot 2^{30}]} + 2^{15}\bigl(R_A[i] + C_B[j]\bigr),$$
where $R_A[i] = \sum_k u_A[i,k]$ and $C_B[j] = \sum_k u_B[k,j]$. Public $C_{\text{shift}}[i,j]$ is encoded in canonical 20-bit limbs $(c_{\text{lo}}, c_{\text{hi}})$ with $c_{\text{lo}} < 2^{20}$ and $c_{\text{hi}} < 2^{19}$.

1. **`direct` (Karatsuba 8-bit limb multiplication):**
   - Computes $S_0 = A_0 B_0$, $S_2 = A_1 B_1$, and $S_1 = (A_0 + A_1)(B_0 + B_1) - S_0 - S_2$ using $3 n^3$ R1CS multiplications.
   - For all $n \le 128$, $\max S_{\text{mid}} \le 128 \cdot 510^2 = 33.29\text{M} \ll P_{\text{KB}}/2$.
   - Exact 2-column 20-bit carry propagation binds $(S_0, S_1, S_2)$ and $O(n)$ pre-split $(R_A, C_B)$ to public $(c_{\text{lo}}, c_{\text{hi}})$ with maximum equation magnitude $< 40\text{M} \ll P_{\text{KB}}/2$.
   - **Algebraic soundness error:** $0$ (deterministic integer identity).

2. **`field` (Limb-Batched Quintic-Extension $\mathbb{F}_{P^5}$ Freivalds):**
   - Witness matrices $M_0, M_1, M_2 \in \mathbb{Z}_{\ge 0}^{n \times n}$ are simultaneously range-bounded ($M_0, M_2 < n \cdot 2^{16}$, $M_1 < 2n \cdot 2^{16}$) and carry-bound to public $(c_{\text{lo}}, c_{\text{hi}})$ by the same zero-wrap 2-column carry gadget.
   - Because $|\Delta_t[i,j]| = |(A B)_{\text{limb } t} - M_t| < 2^{24} \ll P_{\text{KB}}/2$ for all $n \le 128$, $\Delta_t \equiv 0 \pmod{P_{\text{KB}}} \iff \Delta_t = 0$ over $\mathbb{Z}$.
   - Using Fiat-Shamir challenges $\gamma \in \mathbb{F}_{P^5}$ and $r \in \mathbb{F}_{P^5}^n$ over the irreducible quintic trinomial $X^5 + X^2 - 1$, the circuit checks:
     $$(A_0 + \gamma A_1)\bigl((B_0 + \gamma B_1) r\bigr) = (M_0 + \gamma M_1 + \gamma^2 M_2) r \quad \text{in } \mathbb{F}_{P^5}^n.$$
   - **Algebraic soundness error:** $\le 3 / P_{\text{KB}}^5 \approx 2^{-153.35} \ll 2^{-128}$ (degree-2 polynomial in $\gamma$ plus Freivalds vector $r$).

3. **`crt` (12-Prime 13-Bit Small-Prime CRT Freivalds):**
   - Uses 12 distinct 13-bit primes $p_s \in \{7919, 7907, 7901, 7883, 7879, 7877, 7873, 7867, 7853, 7841, 7829, 7823\}$.
   - **Exact integer soundness:** For all $n \le 128$, integer residual bound $H = 2n \cdot 2^{30} \le 2^{38} = 274.88 \times 10^9 < 7823 \times 7829 \times 7841 = 480.23 \times 10^9$. Thus at most **2** primes divide any nonzero residual $D_{i,j}$, leaving at least **10** non-dividing primes:
     $$\varepsilon_{\text{CRT}} \le \frac{7919 \cdot 7907}{\prod_{s=1}^{12} p_s} = \prod_{s=3}^{12} \frac{1}{p_s} \le 2^{-129.33} < 2^{-128}.$$
   - **Zero-wrap limb reduction:** For each prime $p_s$ and challenge $r_k \in [0, p_s - 1]$, precompute $r'_k = 2^8 r_k \bmod p_s$ and $r''_k = (-2^{15} r_k) \bmod p_s$, giving strictly non-negative accumulations:
     $$\sum_{k=0}^{n-1} \bigl(b_0[j,k] r_k + b_1[j,k] r'_k + r''_k\bigr) = V_{s,j} + p_s Q^B_{s,j}$$
     and analogously for $A_{\text{link}}$ using canonical derived residues $V'_{s,j} = 2^8 V_{s,j} \bmod p_s$ and $V''_{s,j} = (-2^{15} V_{s,j}) \bmod p_s$ ($0 \le V, V', V'' < p_s$, unsigned quotients $Q^B, Q^A < 2^{16}$).
   - Worst-case equation magnitude at $n = 128, p_s = 7919$:
     $$128 \cdot 511 \cdot 7918 + 7918 + 7919 \cdot 65535 = 1{,}036{,}879{,}873 < P_{\text{KB}}/2 = 1{,}065{,}353{,}216.$$
   - All residue and quotient range proofs scale strictly as **$O(s \cdot n)$** instead of $O(n^2)$!

## 4. Complete Protocol Soundness Budget

Under Spartan-WHIR Full-ZK (`116`-bit classical JohnsonBound, or exact reported `attainable_bits` on tiny `n=4` circuits), the complete soundness error is bounded by the union of:
1. Spartan-WHIR SNARK soundness ($\le 2^{-116}$ or reported `security_bits`),
2. Poseidon2-16 commitment collision resistance ($\approx 2^{-124}$ from 248-bit capacity), and
3. Algebraic matrix-check error ($0$ for `direct`, $\le 2^{-153.35}$ for `field`, $\le 2^{-129.33}$ for `crt`).

All three modes remain post-quantum hash/lattice-compatible (unlike RAMZK-04's classical discrete-log Ristretto255 Sigma protocol), non-interactive NIZK under Poseidon2 Fiat-Shamir, and strictly separate from the Bitcoin payment-inclusion circuit.
