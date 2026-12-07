# RIOT-Q v0.4 — Comparative findings

## Size and work

| Profile | Digest bits | Signature B | Public key B | Keygen transitions | Sign / verify transitions | Directed decreases >= |
|---|---:|---:|---:|---:|---:|---:|
| PMCS-v1 | 256 | 2560 | 64 | 20400 | 10200 | 9 |
| CS384 | 384 | 1600 | 64 | 12750 | 6375 | 1 |
| PG384 | 384 | 2240 | 64 | 17850 | 8925 | 2 |

CS384 is a 37.5% signature reduction and PG384 a 12.5% reduction relative to v1. The profiles are not security-equivalent. PG384 has a weaker encoding-distance lower bound than v1, despite a wider digest; it offers a stronger lower bound than the CS384 comparator. It is not shown to outperform existing schemes. None meets the 1024-byte target. The 8192-position candidate is deferred because of high chain work and a new index format.

## Known limitations and research questions

1. Lexicographic rank-prefix bias: using ranks 0 through 2^384-1 out of the full central rank restricts the first CS384 coordinate to 0..5. For each PG384 group, ranks 0 through 2^64-1 restrict the first coordinate to 0..2. These bounds follow from the first-coordinate values of rank zero and the last used rank and lexicographic order. This is not a demonstrated forgery but makes distribution and effective chain exposure explicit. Future work should analyze alternative encoders and chosen-message security; uniformizing marginals alone is not a proof.
2. SHA-384 message digests raise the ideal generic quantum collision query exponent from ~85 to 128 relative to 256-bit message digests, but chain and commitment outputs remain 256 bits. Multi-target attacks, security reductions, adversarial quantum queries, and alternative commitment openings are not analyzed. Do not equate wider digest with 128-bit overall quantum security.
3. Key reuse remains prohibited. The v1 synthetic reuse experiment reproduces; no quantitative reuse threshold is established for either new profile. In-memory synchronization cannot prevent duplication or rollback across processes or backups.
4. Exact encoding uses variable-time BigInteger operations; hash-chain paths and JVM behavior have not been hardened. Fixed aggregate transitions do not establish constant-time behavior.
5. No formal EUF-CMA proof, independent review, reproducible timing benchmark, wallet persistence, replay protection, chain identifier binding, network integration or resource-exhaustion evaluation. Message bytes are generic. Profiles are external metadata and public keys have no wire-format version field.
6. The test vectors are generated in a separate Python implementation using inclusion-exclusion and polynomial reduction, and checked by Java. This is functional cross-checking, not independent third-party review.

## Next milestone

Analyze the rank-prefix bias and possible alternatives, formalize the security model (including quantum queries and commitment security), compare against WOTS+/constant-sum prior art under the same assumptions, and investigate whether grouping improves an actual provable bound. Do not optimize the 1 KB target at the expense of justified security. No production use.
