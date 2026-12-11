# RAMZK-05 Mathematical Notes: RamFRI Stronger Local Codes, Larger Graphs & Evaluation Binding

Date: 2026-12-11.

**Operational boundary:** Spartan-WHIR remains the operational payment-proof backend (`replaces_whir: false`). RamFRI continues strictly as a separate coding-theory research arm.

## 1. Larger Ramanujan Projective-Plane Tanner Codes $T(\mathrm{PG}(2, q), C_0)$

For any prime power $q$, the point-line incidence graph of $\mathrm{PG}(2, q)$ is a $\Delta = (q+1)$-regular bipartite Ramanujan graph with:
- $V = 2(q^2 + q + 1)$ vertices,
- $N = (q+1)(q^2 + q + 1)$ edges,
- girth $6$ (so every closed neighborhood star $\{v\} \cup N(v)$ contains exactly $\Delta + 1$ vertices and $\Delta^2$ distinct edges), and
- second adjacency eigenvalue $\lambda_2 = \sqrt{q}$.

Installing an MDS Generalized Reed-Solomon local code $C_0 = \mathrm{GRS}[\Delta, k_0, d_0 = \Delta - k_0 + 1]$ over $\mathbb{F}_{257}$ at every vertex yields the Sipser-Spielman certified minimum relative distance lower bound whenever $d_0 > \sqrt{q}$:
$$\delta_{\text{SS}} \ge \frac{d_0}{\Delta}\left(\frac{d_0}{\Delta} - \frac{\sqrt{q}}{\Delta}\right) = \frac{d_0(d_0 - \sqrt{q})}{(q+1)^2}, \qquad d_{\text{SS}} = \lceil N \cdot \delta_{\text{SS}} \rceil.$$

Key structural observations from executing exact $\mathbb{F}_{257}$ sparse Gaussian elimination across $q \in \{3, 4, 5, 7, 8\}$ ($N = 52 \dots 657$):
1. **Local redundancy collapse boundary:** When $k_0 < \Delta / 2$ (e.g. $\mathrm{PG}(2,4)$ with $\mathrm{GRS}[5, 2, 4]$ where $r_0 = 3$, $V \cdot r_0 = 126 > N = 105$), the global check matrix reaches full rank $105$ and the code collapses to $k = 0$ ($R = 0$).
2. **Rate vs. distance frontier:** Choosing $k_0 > \Delta / 2$ lifts code rate dramatically from `5.77%` ($\mathrm{PG}(2,3)$) to **`33.87%`** ($\mathrm{PG}(2,5)\ \mathrm{GRS}[6,4,3]$, $k = 63, N = 186$) and **`25.66%`** ($\mathrm{PG}(2,7)\ \mathrm{GRS}[8,5,4]$, $k = 117, N = 456$), while half-rate local codes push certified Sipser-Spielman distance up to **$d_{\text{SS}} \ge 84$** ($\mathrm{PG}(2,7)\ \mathrm{GRS}[8,4,5]$) and **$d_{\text{SS}} \ge 89$** ($\mathrm{PG}(2,8)\ \mathrm{GRS}[9,5,5]$, $N = 657$).
3. **Persistent local-tester saturation:** Across all 7 nontrivial codes, exact nullspace checks confirm a concrete single-vertex defect exists (`rank(H_{-0}) < rank(H)`). Because $p_1$ scales as $1/V$ (single-vertex), $2/V$ (edge-pair), and $(\Delta+1)/V$ (closed-star), the 128-bit i.i.d. query schedule $t_{128} \approx 128 \ln 2 / p_1$ opens $\Theta(N)$ edge views and **still saturates 100% ($N/N$) of symbols** across all graphs up to $N = 657$.

## 2. Evaluation Binding Study: Tensor Composition vs. Algebraic Quotient

Because Tanner codes $T(\mathrm{PG}(2,q), C_0)$ are linear but not closed under polynomial vanishing-quotient division $f(X) \mapsto (f(X) - y)/(X - z)$, local syndrome checks alone cannot bind out-of-domain polynomial evaluations with $o(N)$ openings. We compare two established evaluation-binding architectures executed over $\mathbb{F}_{257}$:

1. **Tensor-Code / Ligero-Brakedown Composition over $\mathrm{PG}(2,q)$ Tanner Codes:**
   - Arrange $M = r \cdot k$ message symbols into $U \in \mathbb{F}^{r \times k}$, encode each row with Tanner generator $G$ into $M_{\text{enc}} \in \mathbb{F}^{r \times N}$, and Merkle-commit the $N$ columns.
   - Given tensor evaluation $y = q_{\text{row}}^\top U q_{\text{col}}$, the prover sends $v = q_{\text{row}}^\top M_{\text{enc}} \in C$ and proximity fold $w = \alpha^\top M_{\text{enc}} \in C$.
   - Any forged codeword $v' \in C$ decoding to $y' \ne y$ differs from $v$ in at least $d(C) \ge d_{\text{SS}}$ columns (`57/105 = 54.3%` on $\mathrm{PG}(2,4)\ \mathrm{GRS}[5,3,3]$; `65/186 = 35.0%` on $\mathrm{PG}(2,5)\ \mathrm{GRS}[6,4,3]$), giving sound **$O(\sqrt{M})$** evaluation binding directly over expander/Tanner codes without algebraic quotient structure.
2. **Multilinear Sumcheck + Reed-Solomon Quotient Binding (WHIR/BaseFold/FRI control):**
   - Executes $m$-round sumcheck reducing $f(z) = \sum_{x \in \{0,1\}^m} f(x)\,\mathrm{eq}(x, z)$ to a single claim $f(r) = y_r$, then checks the quotient $(f(\omega) - y_r)/(\omega - r) \in \mathrm{RS}[N, k-1]$.
   - Forged claims $y_r + 1$ induce exact MDS distance $N - k + 1$ (`49/64 = 76.56%` at $m=4$; `97/128 = 75.78%` at $m=5$), yielding **$O(\log^2 M)$** proofs with folding.

**Decision:** `KEEP_SEPARATE_CODING_RESEARCH_ARM_RETAIN_WHIR_OPERATIONAL`. Tensor composition provides a sound $O(\sqrt{M})$ evaluation-binding path for expander/Tanner codes, while WHIR's $O(\log^2 M)$ algebraic folding proofs remain vastly more succinct for Bitcoin payment proofs.
