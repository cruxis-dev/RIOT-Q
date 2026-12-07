# RIOT-Q v0.3 — Mathematical parameter study

Status: research only. No wire-format or Java implementation changes. No security proof, claimed novelty, or production suitability. This report studies independent forward-only hash chains; it does not rule out other cryptographic constructions.

## Threat model and digest width

The existing PMCS-v1 public salt is known before the adversary requests its one classical signature. If the adversary finds two distinct messages with the same salted digest, it can request a signature for one and reuse it for the other. In an ideal hash oracle model the generic quantum collision algorithm uses on the order of 2^(b/3) queries for b-bit outputs. For b=256 this is approximately 2^85.33; b=384 raises the exponent to 128. These are query estimates under idealized resource assumptions, not hardware estimates or security proofs. A wider digest addresses only this attack route. Chain preimages, commitments, multi-target effects, the choice of adversarial model and proof losses still require analysis.

## Directed-distance lemma

Let k be the number of byte coefficients, and t distinct GF(256) evaluation points, with 1 <= k <= t <= 256. Two distinct coefficient vectors differ by a nonzero polynomial of degree at most k-1. Thus at least t-k+1 evaluation positions differ. Each mirrored pair contributes exactly one decrease and one increase when its evaluation differs. The minimum directed distance is therefore t-k+1 (tight for arbitrary digests, by a polynomial with k-1 selected roots). The lemma does not multiply security exponents by the number of decreasing coordinates. It only constrains pure forward advancement of a previously disclosed signature.

For k=48 (384 bits), t=56 preserves the original minimum directed distance of nine. With 32-byte chain blocks and 256 positions per chain, this would require 112 blocks = 3584 signature bytes and 56*255 = 14280 chain transitions each for signing and verification. Key generation takes 28560 transitions. This is a hypothetical parameter variant, not implemented or assigned a security level; a new version would require domain separation and new test vectors. A 32-byte commitment and chain outputs are not independently justified here.

## Capacity of forward-only chains

Suppose a digest is injectively mapped to n independent chain positions, each in {0,...,w-1}. A forward-only forgery is excluded at the encoding level if distinct codewords are incomparable in the coordinatewise partial order. Such a set is an antichain. Products of equal finite chains have maximum antichain size given by the central rank, as established for this signature setting in Revisiting the Constant-sum Winternitz.

Let S=floor(n*(w-1)/2). The central rank has size equal to the coefficient of x^S in (1+x+...+x^(w-1))^n, calculated exactly by inclusion-exclusion:

A(n,w) = sum from j=0 to min(n,floor(S/w)) of (-1)^j * C(n,j) * C(S-j*w+n-1,n-1).

An injective antichain encoding of all b-bit strings requires A(n,w) >= 2^b. The accompanying Python study uses integer arithmetic for this decision; floating point is used only for displaying log2 capacities. Small grids are exhaustively enumerated to verify the coefficient formula. The published maximum-antichain theorem is not proven by these tests.

Assuming 32 bytes per chain value and no overhead, 384-bit digests with w=256 need at least 50 chains (1600 bytes). A central constant-sum encoding at those dimensions uses 6375 chain transitions in each direction. This is a capacity result, not a practical implementation, and does not guarantee efficient encoding, distance nine, or unforgeability. At w=8192, 31 chains are combinatorially sufficient (992 bytes), but central-rank signing and verification each take about 127000 transitions, excluding encoding, commitment, and protocol overhead. Such a design requires a new chain-index format, because PMCS-v1 uses one-byte step indices. The table in TEST-RESULTS-v0.3.txt compares other dimensions.

The 1024-byte cap allows at most 32 full blocks; with w=256 even the raw position space is only 2^256 before restricting to an antichain. PMCS mirrored pairs have further redundancy: with 32 chains, only 16 independent field evaluations, or at most 128 bits at w=256. Therefore the proposed target cannot be reached by merely changing evaluation points or widening the digest within PMCS-v1's format. This is not a universal lower bound on signatures or on schemes with different digest assumptions or formats.

## Next research decision

Retain PMCS-v1 as a baseline. Compare a 384-bit mirrored candidate and an efficient central-rank encoding reference, explicitly crediting prior art. Measure encoding overhead and chain work, then investigate whether imposing a directed-distance constraint yields any measurable benefit beyond known constant-sum designs. No claim of originality for central-rank encoding. Do not select production parameters or design wallets until the security model and cryptanalysis justify it.

## References

- Brassard, Hoyer, Tapp, Quantum Algorithm for the Collision Problem: https://arxiv.org/abs/quant-ph/9705002
- Revisiting the Constant-sum Winternitz: https://eprint.iacr.org/2023/850
- Existing RIOT-Q specification: ../specification/PMCS-v1.md
