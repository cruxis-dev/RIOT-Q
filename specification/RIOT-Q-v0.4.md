# RIOT-Q v0.4 — CS384 and PG384 research profiles

Status: experimental, unaudited, strictly one-time. Not compatible with PMCS-v1. No security level is established. This document fixes a reproducible research format, not a standard. All algorithms are independently implemented for this project; the mathematical ideas draw on prior art. No use with real assets.

## Parameters

| Profile | ID | Digest | Chains | Chain bytes | Signature bytes | Directed distance lower bound |
|---|---:|---|---:|---:|---:|---:|
| CS384 | 1 | SHA-384 | 50 | 32 | 1600 | 1 |
| PG384 | 2 | SHA-384 | 70 | 32 | 2240 | 2 |

All chains have 256 positions (0..255). Public key = 32-byte random salt followed by a 32-byte commitment. Profile ID is external metadata; caller must select it explicitly. There is no self-describing wire envelope, blockchain serialization or persistent private-key format. All indices and tags below are unsigned single bytes. Concatenation is denoted by ||.

## Domain-separated hashes

D = hex 52510004. For profile p, tag t, and 32-byte salt S, prefix B(t) = D || byte(p) || byte(t) || S.

- Message digest d = SHA-384(B(1) || message).
- Chain transition F(i,j,v) = SHA-256(B(2) || byte(i) || byte(j) || v), for i in [0,n-1] and j in [0,254].
- Commitment C = SHA-256(B(3) || endpoint[0] || ... || endpoint[n-1]).

Hash functions use the Java standard provider. Neither SHA algorithm is a RIOT-Q invention. No third-party runtime dependency is used. Domain separation distinguishes operations, profiles and the v1 construction.

## Exact central-rank encoding

For n chains and T=floor(n*255/2), define A(k,s) as the number of k-tuples in [0,255] summing to s. A(0,0)=1, A(0,s)=0 otherwise; A(k,s)=sum_{v=0..255} A(k-1,s-v), with negative sums zero. Lexicographically order all n-tuples with sum T (first coordinate most significant). Interpret input bytes as an unsigned big-endian integer r. Return the zero-based r-th tuple, by iterating candidate values in ascending order, counting suffixes and subtracting skipped counts. Java uses sliding-window dynamic programming; Python test vectors use inclusion-exclusion. The used ranks are a prefix of the full space; this causes significant position bias and is intentionally not claimed secure.

CS384 applies this encoder to all 48 digest bytes with n=50 (T=6375). Capacity is at least 2^384, while n=49 is insufficient for this construction.

PG384 interprets the 48 digest bytes as ascending coefficients of a degree-at-most-47 polynomial over GF(256), modulus 0x11d. Evaluate at field elements 1..56 in order. Partition the 56 evaluations into seven consecutive groups of eight bytes. Encode each group independently with n=10 (T=1275), and concatenate the seven vectors in order. Each group has capacity at least 2^64. Total position sum is 8925.

## Key generation, signing, verification

Generate S and n independent 32-byte chain seeds with SecureRandom. Compute each chain endpoint by applying F at j=0..254. Public key is S || C. Sign only once: encode d to positions a; output, in chain order, the value reached after transitions j=0..a[i]-1 from seed i (zero transitions if a[i]=0). Consume the in-memory key before generating the signature and overwrite retained seed arrays on exit (best effort, not guaranteed JVM erasure). Verify exact lengths, recompute positions, advance signature blocks from j=a[i] to 254, and compare the resulting commitment to C. A valid signature requires equality. Caller must not mutate input arrays during an operation. The in-memory key guard is not durable state management. No key import/export is provided.

Key generation requires n*255 chain transitions; signing requires sum(a); verification requires n*255-sum(a). These counts exclude digest, commitment, encoding and allocation overhead. They do not imply constant time. No production constant-time or memory-erasure guarantees.

## Encoding-level lemma

Distinct equal-sum tuples are incomparable coordinatewise: if every coordinate of one were >= the other, equality of sums forces equality everywhere. CS384 is injective on 384-bit digests, so distinct digests require at least one decrease and one increase. For PG384, distinct polynomials differ at >=56-47=9 evaluation points, since a nonzero polynomial of degree <=47 has at most 47 roots. Nine differing evaluations occupy at least two groups of eight, and each changed group has one or more decreases and increases by injectivity and equal sums. Thus PG384 requires at least two decreases and two increases in either direction. This is a lower bound, not a proven tight bound on chain distance, and not a security exponent or unforgeability proof.

## Prior art

Constant-sum encoding is established research (Bos and Chaum, 1992; Bienstock, Escudero and Polychroniadou, Revisiting the Constant-sum Winternitz One-time Signature with Applications to SPHINCS+ and XMSS, https://eprint.iacr.org/2023/850). PG384 is an experimental combination of polynomial evaluations and grouped constant-sum encoding. No claim of global novelty or superior security is made. NIST SP 800-208 (https://csrc.nist.gov/pubs/sp/800/208/final) describes standardized stateful hash-based signatures and the importance of key state. RIOT-Q is not a NIST-approved scheme.
