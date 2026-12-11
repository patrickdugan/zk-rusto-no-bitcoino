# HF-06 temporal algebra audit

This audit derives the interval and periodic arithmetic used to evaluate the
temporal factors of the residual query. The independent Python implementation
uses the frozen HF-04 arbitrary-integer field oracle and compares its answers
with dense coefficient vectors evaluated by the original multilinear routine.
Native HF-06 gate measurements are a separate evidence stage.

## Field and point convention

All identities hold over a commutative field, including the experiment's cubic
extension `F_p[u]/(u^3-2)` with `p=18446744069414584321`. Set `T=2^ell` and use
MSB-first coordinates `x[0],...,x[ell-1]` for time. For a row `t`, define

\[
\chi_t(x)=\prod_{i=0}^{\ell-1}
\begin{cases}
x_i,&\text{bit }\ell-1-i\text{ of }t\text{ is }1,\\
1-x_i,&\text{that bit is }0.
\end{cases}
\]

The full query point is time coordinates followed by coordinate coordinates.
This agrees with the frozen time-major vector layout `index=t*d+j` and its
MSB-first MLE convention.

The weighted full-cube identity follows by distributing the factors:

\[
\sum_{t=0}^{T-1}\rho^t\chi_t(x)
=\prod_{i=0}^{\ell-1}
\left((1-x_i)+x_i\rho^{2^{\ell-1-i}}\right).
\]

Every exponent is a nonnegative integer. The constant term uses `rho^0=1`,
including at `rho=0`. This polynomial identity supplies the full-cube case
without an inverse or a cancellation assumption.

## Anchored intervals

For public integer bounds `0 <= L <= U <= T`, define

\[
F_{L,U}(x)=\sum_{t=L}^{U-1}\rho^{t-L}\chi_t(x).
\]

An empty interval evaluates to zero. For a nonempty interval, partition
`[L,U)` into its maximal aligned binary blocks, ordered from left to right.
Write one such block as `[a,a+2^s)`. Its low `s` bits vary freely, while its
higher bits remain fixed. Let `psi_a` be the product of equality factors for
those fixed higher bits. The block contribution is

\[
\rho^{a-L}\psi_a(x)
\prod_{i=\ell-s}^{\ell-1}
\left((1-x_i)+x_i\rho^{2^{\ell-1-i}}\right).
\]

The first block begins at `a=L`, so its anchored power is one. Consecutive
blocks are adjacent. After a block of size `2^s`, the next anchored power is
obtained by multiplying the previous power by `rho^(2^s)`. The final block
needs no update. A full-cube interval has one block and therefore never asks
for an unnecessary power beyond the repeated-squaring ladder.

The implementation calculates all fixed-prefix factors in one traversal of
the interval tree. At a partial node it follows only children intersecting
the public interval, multiplying by the corresponding equality factor. A
fully covered node emits its accumulated prefix factor and stops descending.
This preserves shared prefixes. Numerical zero values of dynamic inputs do
not change the traversal.

## Periodic coefficients

For a public coefficient pattern `c[0],...,c[q-1]` and a public phase `phi`,
define

\[
F^c_{L,U,\phi}(x)
=\sum_{t=L}^{U-1}\rho^{t-L}
c_{(t-L+\phi)\bmod q}\chi_t(x).
\]

For each suffix length `s`, the residue table stores

\[
D_s[r]=\sum_{\substack{0\le u<2^s\\u\bmod q=r}}
\rho^u\chi_u(x_{\ell-s},...,x_{\ell-1}).
\]

Initialize `D_0[0]=1` and every other residue to zero. When the next suffix bit
has weight `2^s` and coordinate `z=x[ell-1-s]`, use

\[
D_{s+1}[r]=(1-z)D_s[r]
+z\rho^{2^s}D_s[(r-2^s)\bmod q].
\]

The two terms must both be added when their residue indexes coincide. This
occurs for `q=1` and for powers of two in `q=2,4,...`; overwriting one branch
would change the polynomial.

For a block beginning at `a`, its periodic contribution is

\[
\rho^{a-L}\psi_a(x)
\sum_{r=0}^{q-1}c_{(a-L+r+\phi)\bmod q}D_s[r].
\]

The coefficient phase is measured from the anchored interval's start. The
formula retains `a-L` when an interval begins inside a period or a binary
block. The Python oracle tests shifted phases and truncated periods directly
against dense coefficient arrays.

## Residual factors and phase conventions

The frozen residual tensor formula is

\[
\widetilde g(x,y)=P(x)\widetilde a(y)
-\sum_k C_k(x)\widetilde h_k(y),
\]

where `h_k=A_k^T a` and

\[
P=\sum_{r=1}^{n}\rho^{r-1}
\left(\chi_{r+1}+b_{r-1}\chi_{r-1}\right),
\qquad
C_k=\sum_{r=1}^{n}\rho^{r-1}
\mathbf 1[s_{r-1}=k]\chi_r.
\]

Here arrays `b` and `s` use zero-based indexes. The accelerated decomposition
is therefore:

| Factor | Public interval | Coefficient indexed by `t-L` | Phase |
|---|---|---|---:|
| Successor contribution to `P` | `[2,n+2)` | Constant one | 0 |
| Previous-state contribution to `P` | `[0,n)` | `b[t]` | 0 |
| Operator contribution `C_k` | `[1,n+1)` | `1[s[t-1]=k]` | 0 |

The first interval gives `F_{2,n+2}`. The previous-state term vanishes when
every public `b` entry is zero. The operator masks partition the interval,
which gives

\[
\sum_k C_k=F_{1,n+1}.
\]

The implementation computes every active operator except the last from its
periodic mask, then recovers the last by subtraction from this total. With one
active operator, its coefficient is the total directly. This identity permits
noncommuting matrices because it concerns scalar temporal coefficients.

All bounds fit in `T=nextpow2(n+2)`. Rows beyond `n+1` retain zero residual
coefficients, so the factorization preserves padding. The descriptor and
Claims encoders retain the original operator schedule and recurrence arrays;
changing their evaluation arithmetic leaves those bytes unchanged.

## Public period verification and fallback

The period cap is 32. This includes the registered 21-step schedule while
keeping residue-table allocation bounded. Each candidate period `q` is checked
against every supplied sequence entry:

\[
v_i=v_{i\bmod q}\quad\text{for every }0\le i<n.
\]

The smallest passing period is recorded. A finite sequence of length at most
32 always admits its length as a period. This describes the supplied finite
sequence; an extension beyond its declared length has no role in the circuit.
A sequence longer than 32 can fail every allowed period. Tests perturb the
last coefficient to ensure a matching initial prefix cannot establish
eligibility.

The two new arithmetic modes follow this contract:

| Mode | Behavior |
|---|---|
| Interval | Accelerate `F_[2,n+2)`; evaluate the operator and general-b contributions through the existing linear method |
| Periodic, both public periods verified | Accelerate the successor, operator masks, and nonzero periodic-b contribution |
| Periodic, either sequence has no period at most 32 | Use the complete interval implementation |

The public metadata records the cap, the independently verified schedule and
`b` periods, eligibility, and the explicit fallback name
`compact_interval_sparse`. It uses the policy identifier
`smallest_verified_finite_prefix_period`. Period checks consume public
coefficients only. Dynamic `rho`, point coordinates, other field challenges,
and retained transcript state cannot change eligibility or structural work.

The registered generator uses

\[
s_j=\left((j^2+3j+\lfloor j/3\rfloor)\bmod7\right)\bmod2.
\]

Replacing `j` by `j+21` adds `7(6j+73)` inside the first modulus. Hence this
schedule is 21-periodic. The retained Hecke and generic controls share it and
use zero `b`. The opportunity follows from that public schedule structure.

## Arithmetic work and its limits

Let `B` be the number of maximal aligned blocks in a nonempty interval.
For `ell>0`, `B <= 2*ell`. A contiguous interval has at most two partial
nodes per tree depth, so a shared-prefix traversal uses `O(ell)` field
products. The power ladder takes `ell-1` squarings; updating anchored powers
takes `B-1` multiplications.

A residue table uses `O(q*ell)` extension-field operations and storage.
Each block's coefficient sum adds `O(q)` public scalar operations, giving
`O(q*ell)` work across the interval. For operator indicators, every residue
belongs to one operator. Folding public zero and unit coefficients makes the
total mask-sum work across all operators `O(q*ell)`; the block-factor work is
`O(K*ell)`, with `K<=q` for an eligible schedule. The host loop can still scan
`K*q` entries per block. These arithmetic bounds describe the folded circuit,
and the emitted Boolean ledger remains the measured cost objective.

With separately verified schedule and `b` periods, the periodic temporal
arithmetic is `O((q_schedule+q_b)*ell)`. Coordinate MLEs, matrix adjoints and
the exact Claims transition retain their existing work. The interval mode
keeps an `O(n)` contribution for arbitrary operator schedules and general `b`.

Independent prefix equality products for every block would add `O(ell^2)`
work. The shared traversal and sequential power updates are required for the
stated logarithmic interval construction. The Python module implements those
choices explicitly. Native code and emitted counts require their own review.

## Independent checks

The following local tests passed before native HF-06 measurements:

| Check | Cases or coverage |
|---|---:|
| Full-cube weighted identity | 32 combinations of cube sizes and cubic rho values |
| Every small anchored interval, including empty intervals | 666 |
| Periodic intervals with phases, truncations and general coefficients | 324 |
| General-b residuals around period and padding boundaries | 153 |
| Complete small Boolean cubes, including padded rows | 144 points |
| Residue collisions | q=1,2,4,7,21,32 and every suffix length through seven bits |
| Public interval covers | All n=1..4096 for the three residual intervals |
| Period verification | Rotated period21, cap32, short finite sequences and late perturbations |
| Fallback | Schedule-only, b-only, and joint failures of period eligibility |

Eleven tests pass in `test_temporal_algebra.py`. They use the frozen dense
coefficient construction and bottom-up MLE as their comparison oracle. Tests
also check bounded canonical helper inputs and confirm that evaluation leaves
the input data and exact Claims bytes unchanged.

Relevant files:

- [Independent temporal oracle](temporal_algebra.py)
- [Algebra tests](test_temporal_algebra.py)
- [Frozen dense reference](../hf04/reference.py)
- [Registered schedule generator](../hf02/prepare_requests.py)
- [HF-05 parent result](https://github.com/patrickdugan/zk-rusto-no-bitcoino/tree/d807c84cc129466d0068ec99176396ab3664b1bd/research/heckefolds/hf05)
