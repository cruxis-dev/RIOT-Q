# RIOT-Q

### Experimental post-quantum signatures for digital assets

![Research version](https://img.shields.io/badge/research-v0.8.1--alpha-16803c)
![Java](https://img.shields.io/badge/Java-21%2B-007396)
![License](https://img.shields.io/badge/license-MIT-blue)
![Security](https://img.shields.io/badge/security-unaudited-orange)

**An open-source cryptographic research project by Static Riot.**

> [!WARNING]
> RIOT-Q is experimental and unaudited. No security level has been established. Do not use any RIOT-Q profile to protect real funds, sign live cryptocurrency transactions, or secure production systems. All six underlying profiles are strictly one-time signatures. The finite-capacity Merkle wallet remains experimental. v0.8.1 adds optional encrypted storage, but legacy wallets remain plaintext and no production checkpoint backend is supplied. Passing tests is not a security proof.

## Overview

RIOT-Q investigates custom hash-based digital signature constructions for cryptocurrency wallets, transaction authorization and blockchain verification. Its central research question is whether polynomial encodings and constant-sum hash-chain constructions can offer useful signature-size, computational-cost and security trade-offs relative to existing post-quantum schemes.

The project independently implements its mathematical encoding and signature composition in Java. SHA-256, SHA-384, secure randomness and finite-field mathematics are established primitives, not inventions of RIOT-Q. The originality of the overall constructions remains to be established through literature review and independent analysis. No external runtime libraries are required.

A sufficiently capable fault-tolerant quantum computer would threaten elliptic-curve signatures such as ECDSA and Schnorr. Hash-based signatures are a different approach, but using a hash function alone does not establish quantum resistance. RIOT-Q targets resistance against known quantum attacks, not a guarantee of being quantum-proof. Existing blockchains would require compatible protocol changes or other supported integration mechanisms before adopting a new signature scheme.

## Contents

- [Current status and profiles](#current-status-and-profiles)
- [Build and test](#build-and-test)
- [Project structure](#project-structure)
- [PMCS-v1 specification](#pmcs-v1-specification)
- [v0.2 — Initial cryptanalysis](#v02--initial-cryptanalysis)
- [v0.3 — Mathematical parameter study](#v03--mathematical-parameter-study)
- [v0.4 — CS384 and PG384 specification](#v04--cs384-and-pg384-specification)
- [v0.5 — Rank-spread encoding and wide commitments](#v05--rank-spread-encoding-and-wide-commitments)
- [v0.6 — Performance benchmarks](#v06--performance-benchmarks)
- [v0.7 — Stateful Merkle wallet](#v07--stateful-merkle-wallet)
- [v0.7.1 — Merkle validation](#v071--merkle-validation)
- [v0.8 — Offline synthetic test chain](#v08--offline-synthetic-test-chain)
- [v0.8.1 — Infrastructure hardening](#v081--infrastructure-hardening)
- [Security and limitations](#security-and-limitations)
- [Changelog](#changelog)
- [Roadmap](#roadmap)
- [Contributing and license](#contributing-and-license)
- [References](#references)

## Current status and profiles

Research milestone: **v0.8.1-alpha**. Maven artifact: `dev.staticriot:riot-q-research:0.8.1-alpha`. All six earlier one-time profile wire formats are preserved. v0.7 adds a finite-capacity Merkle wrapper around BPG384_WIDE, a persistent reservation journal, an external checkpoint interface and a compatible allocation optimization. v0.8 adds a deterministic offline synthetic ledger with authenticated transaction and block serialization; existing signature and wallet formats are unchanged. v0.8.1 adds optional encrypted cached wallets, a local checkpoint journal, persistent ledger replay and parallel verification.

| Parameter | PMCS-v1 | CS384 | PG384 |
| --- | ---: | ---: | ---: |
| Message digest | SHA-256 | SHA-384 | SHA-384 |
| Chain hash / commitment | SHA-256 | SHA-256 | SHA-256 |
| Chain count | 80 | 50 | 70 |
| Positions per chain | 256 | 256 | 256 |
| Chain block | 32 B | 32 B | 32 B |
| Public key | 64 B | 64 B | 64 B |
| Signature | 2,560 B | 1,600 B | 2,240 B |
| Key generation transitions | 20,400 | 12,750 | 17,850 |
| Signing transitions | 10,200 | 6,375 | 8,925 |
| Verification transitions | 10,200 | 6,375 | 8,925 |
| Minimum directed decreases (lower bound) | 9 | 1 | 2 |
| One-time keys | Yes | Yes | Yes |
| Established security level | None | None | None |

CS384 reduces the signature size by 37.5% and PG384 by 12.5% relative to PMCS-v1. These are byte-count comparisons, not comparisons at an equivalent security level. Transition counts exclude hashing overhead outside the chains, encoding and allocations; they are not timing measurements. The original PMCS-v1 wire format remains unchanged.

### New v0.5 profiles

| Parameter | BCS384 | BPG384 | BPG384_WIDE |
| --- | ---: | ---: | ---: |
| Message digest | SHA-384 | SHA-384 | SHA-384 |
| Chain hash / commitment | SHA-256 | SHA-256 | SHA-384 |
| Chains | 50 | 70 | 70 |
| Chain block | 32 B | 32 B | 48 B |
| Public key | 64 B | 64 B | 80 B |
| Signature | 1,600 B | 2,240 B | 3,360 B |
| Key generation transitions | 12,750 | 17,850 | 17,850 |
| Signing or verification transitions | 6,375 | 8,925 | 8,925 |
| Minimum directed decreases (lower bound) | 1 | 2 | 2 |
| Established security level | None | None | None |

All are strictly one-time signatures with separate v0.5 wire domains. BCS384 is a reference candidate; BPG384 and BPG384_WIDE preserve the experimental polynomial-grouped construction. No equivalence in cryptographic strength is claimed. The wide profile is a separate research trade-off, not a replacement for the existing profiles.

### Research objectives

- Investigate a defensible 128-bit post-quantum security target with an explicit adversarial model.
- Explore signatures of 1,024 bytes or less, if compatible with justified security.
- Retain compact public keys, reproducible tests and zero third-party runtime dependencies.
- Develop safe many-time signing and wallet integration only after security analysis supports the underlying primitive.
- Publish specifications, negative results, comparisons and independent review openly.

None of these objectives is a claim of achieved security or production readiness.

## Build and test

Requirements: JDK 21 or later; IntelliJ IDEA is optional. Python 3 is optional for the mathematical study and independent reference vectors. Run commands from the repository root, where `pom.xml` is located. The tests are executable Java classes, not JUnit tests. The updated POM binds all nine Java suites to the Maven test phase using the Exec Maven plugin. In IntelliJ, reload Maven and run Lifecycle → clean, then test or package. With Maven installed, `mvn clean test` or `mvn clean package` is equivalent. The JAR is `target/riot-q-research-0.8.1-alpha.jar`; benchmarks live in test sources and are not shipped in the library. Python checks remain separate. The XML was checked but Maven itself was unavailable in the reference environment; validate the build locally.

### Windows PowerShell

If `java` is not recognized, configure the current terminal session using your installed JDK (adjust the folder to match your installation):

```powershell
Get-ChildItem "$env:USERPROFILE\.jdks" -Directory
# Example only: use your actual JDK folder name
$env:JAVA_HOME = "$env:USERPROFILE\.jdks\temurin-25.0.5.1"
$env:Path = "$env:JAVA_HOME\bin;$env:Path"
java -version
javac -version
```

Compile and run all Java suites:

```powershell
New-Item -ItemType Directory -Force out | Out-Null
$sources = Get-ChildItem src/main/java,src/test/java -Recurse -Filter *.java | ForEach-Object { $_.FullName }
javac -d out $sources
if ($LASTEXITCODE -ne 0) { throw 'Compilation failed' }
java -cp "out;src/test/resources" dev.staticriot.riotq.SelfTest
java -cp "out;src/test/resources" dev.staticriot.riotq.AdversarialTest
java -cp "out;src/test/resources" dev.staticriot.riotq.v04.V04Test
java -cp "out;src/test/resources" dev.staticriot.riotq.v05.V05Test
java -cp "out;src/test/resources" dev.staticriot.riotq.v06.V06Test
java -cp "out;src/test/resources" dev.staticriot.riotq.v07.V07Test
java -cp "out;src/test/resources" dev.staticriot.riotq.v07.MerkleValidation quick
java -cp "out;src/test/resources" dev.staticriot.riotq.v08.V08Test
java -cp "out;src/test/resources" dev.staticriot.riotq.v081.V081Test
```

Optional Python checks:

```powershell
py -3 tools/reference_vectors.py --check
py -3 tools/parameter_study.py
py -3 tools/v04_vectors.py --check
py -3 tools/v05_vectors.py --check
```

### Linux / macOS (Bash)

```bash
mkdir -p out
find src/main/java src/test/java -name '*.java' -print0 | xargs -0 javac -d out
java -cp 'out:src/test/resources' dev.staticriot.riotq.SelfTest
java -cp 'out:src/test/resources' dev.staticriot.riotq.AdversarialTest
java -cp 'out:src/test/resources' dev.staticriot.riotq.v04.V04Test
java -cp 'out:src/test/resources' dev.staticriot.riotq.v05.V05Test
java -cp 'out:src/test/resources' dev.staticriot.riotq.v06.V06Test
java -cp 'out:src/test/resources' dev.staticriot.riotq.v07.V07Test
java -cp 'out:src/test/resources' dev.staticriot.riotq.v07.MerkleValidation quick
java -cp 'out:src/test/resources' dev.staticriot.riotq.v08.V08Test
java -cp 'out:src/test/resources' dev.staticriot.riotq.v081.V081Test
python3 tools/reference_vectors.py --check
python3 tools/parameter_study.py
python3 tools/v04_vectors.py --check
python3 tools/v05_vectors.py --check
```

### Recorded test results

| Suite | Checks | Recorded result |
| --- | ---: | --- |
| SelfTest | 2,280 | Passed |
| AdversarialTest | 162 | Passed, including expected synthetic key-reuse failure |
| Python parameter study | 132 | Passed, plus parameter assertions |
| V04Test | 3,339 | Passed |
| V05Test | 3,067 | Passed |
| V06Test | 234 | Passed on Java 21 (provider-dependent) |
| V07Test | 129 | Passed on Java 21 |
| MerkleValidation quick | 184 | Passed on Java 21 |
| V08Test | 68 | Passed on Java 21 |
| V081Test | 51 | Passed on Java 21 |
| **Total counted checks** | **9,646** | **Passed in combined local regression run (Java 21 + Python)** |

The maintainer reproduced Java suites through v0.7 using Maven on Windows JDK 25, with 327 provider-dependent benchmark checks, and completed the separate 22,234-check full v0.7.1 validation. The v0.8 combined regression and benchmark have been run on Java 21/Linux only; GitHub CI and the v0.8 Maven/JDK 25 run remain to be verified. Python reference implementations reproduce deterministic public test vectors; this is cross-implementation checking, not independent third-party review.

Expected Java output:

```text
Passed 2280 checks (not a security proof).
Passed 162 adversarial assertions (includes expected key-reuse vulnerability; not a security proof).
Synthetic reuse fixture: 16 exposures, 22 target candidates.
CS384: 1600 signature bytes; 6375 chain transitions per sign/verify; directed distance >= 1
PG384: 2240 signature bytes; 8925 chain transitions per sign/verify; directed distance >= 2
Passed 3339 v0.4 checks (not a security proof).
n=50, bits=384: first-coordinate support 6 -> 256; exact interval discrepancy < 1 count
n=10, bits=64: first-coordinate support 3 -> 256; exact interval discrepancy < 1 count
BCS384: 1600-byte signature, 64-byte public key, 6375 transitions
BPG384: 2240-byte signature, 64-byte public key, 8925 transitions
BPG384_WIDE: 3360-byte signature, 80-byte public key, 8925 transitions
Passed 3067 v0.5 checks (not a security proof).
Passed 234 v0.6 benchmark checks (provider-dependent count; not a security proof).
Local-only valid-prefix rollback: undetected as expected (no signature attempted).
Independent checkpoint simulation: rollback, stale clone and failed CAS rejected.
Passed 129 v0.7 wallet checks (not a security proof).
Passed 184 Merkle validation checks (quick; not a security proof).
Passed 68 v0.8 ledger checks (not a security proof).
Passed 51 v0.8.1 hardening checks (not a security proof).
```
The v0.6 test also prints a small smoke benchmark. Its assertion count is 234 with seven available profiles and 327 with ten; other counts are possible depending on providers. Do not interpret smoke timings as warmed benchmark results.

## Project structure

The single root README is the canonical human-readable documentation for all research releases. Historical Markdown reports may be retained in Git history; executable tests, vectors, CI configuration, raw test logs and the license remain separate files.

```text
RIOT-Q/
├── .github/workflows/
│   ├── research-tests.yml
│   ├── v04-research.yml
│   └── v05-research.yml
├── src/main/java/dev/staticriot/riotq/
│   ├── RiotQ.java
│   ├── v04/
│   │   ├── ConstantSum.java
│   │   └── ResearchSignature.java
│   ├── v05/
│   │   ├── SpreadEncoding.java
│   │   └── SpreadSignature.java
│   ├── v07/
│   │   ├── MerkleWallet.java
│   │   └── FileCheckpoint.java
│   └── v08/
│       ├── TestChain.java
│       └── PersistentChain.java
├── src/test/java/dev/staticriot/riotq/
│   ├── SelfTest.java
│   ├── AdversarialTest.java
│   ├── v04/V04Test.java
│   ├── v05/V05Test.java
│   ├── v06/
│   │   ├── Benchmark.java
│   │   └── V06Test.java
│   ├── v07/
│   │   ├── V07Test.java
│   │   └── MerkleValidation.java
│   ├── v08/
│   │   ├── V08Test.java
│   │   └── ChainBenchmark.java
│   └── v081/
│       ├── V081Test.java
│       └── HardeningBenchmark.java
├── src/test/resources/riotq/
│   ├── pmcs-v1.properties
│   ├── v04.properties
│   ├── v05.properties
│   └── v07.properties
├── tools/
│   ├── reference_vectors.py
│   ├── parameter_study.py
│   ├── v04_vectors.py
│   ├── v05_vectors.py
│   └── v07_vectors.py
├── research/                  # raw test logs and benchmark reports
├── pom.xml
├── LICENSE
└── README.md
```

## PMCS-v1 specification

Status: research draft, repository milestone v0.2. Wire format unchanged from v0.1. No security level assigned. Never use to protect real assets.

### Notation and parameters

All strings are bytes. `||` denotes concatenation; `u8(x)` is a single unsigned byte. SHA-256 produces 32 bytes. `D = 52 51 00 01` (hex). Define `H_t(s,x) = SHA-256(D || u8(t) || s || x)` with 32-byte public salt `s` and tags 1 (message), 2 (chain), 3 (commitment). Inputs are raw messages, not hex strings. No implicit Unicode normalization, prehashing or transaction serialization. The domain prefix identifies the construction, not the software release.

| Parameter | Value |
|---|---:|
| Field | GF(2^8), modulus 0x11d |
| Digest length | 32 bytes |
| Evaluation points | field bytes 1 through 40 |
| Chain count | 80 |
| Chain length | 255 transitions |
| Chain value | 32 bytes |
| Public key | 64 bytes |
| Signature | 2560 bytes |

### Encoding

Interpret bytes of `d = H_1(s,m)` as coefficients a_0 through a_31 of P(X) = sum(a_j X^j) in increasing degree order. In the field, addition is XOR and multiplication is carryless multiplication reduced modulo x^8+x^4+x^3+x^2+1. Evaluate P at each field byte x=1..40 in that order. Interpret each resulting field byte y as an integer in [0,255]. Set p[2(x-1)] = y and p[2(x-1)+1] = 255-y, where subtraction is ordinary integer arithmetic, not field arithmetic.

### Algorithms

KeyGen: independently sample s and 80 secrets v[i,0] uniformly from 32-byte strings using a cryptographically secure random generator. For i=0..79 and j=0..254 compute v[i,j+1] = H_2(s,u8(i)||u8(j)||v[i,j]). Define pk = s || H_3(s,v[0,255]||...||v[79,255]). Private state consists of the salt, secrets and a single-use state flag. No private-key serialization format is defined. The signer may compute intermediate chain values on demand.

Sign(sk,m): reject null input and an already-consumed key. Irreversibly consume the key before releasing any signature. Compute p by encoding the message with the public salt. Return sigma = v[0,p[0]]||...||v[79,p[79]]. Destroy the secrets as far as the execution environment permits. The current Java guard is only in-process; no durable state is implemented.

Verify(pk,m,sigma): reject null arguments and lengths other than 64 and 2560 for pk and sigma respectively. Parse s from the first 32 bytes of pk, and C from the last 32. Compute p. For each i, parse the corresponding 32-byte signature block, then apply transitions j=p[i] through 254 inclusive (none if p[i]=255). Concatenate the resulting endpoints in chain order; accept iff H_3(s,endpoints)=C. Java uses MessageDigest.isEqual for the final comparison. Caller must provide stable input arrays during calls. This does not constitute a side-channel audit.

### Correctness and cost

Each honest signature block is a chain prefix endpoint; verification completes that chain. The mirror pair sums to 255, so signing and verifying each execute exactly 40*255 = 10200 chain hashes; key generation executes 20400. Sign and verify each also compute one message digest; verify and KeyGen each compute one endpoint commitment. These are hash invocations, not SHA-256 compression-block counts or runtime measurements.

For distinct digests, the difference polynomial is nonzero of degree at most 31 and has at most 31 roots. At least nine evaluation points differ. Each differing mirror pair contributes one decrease and one increase, so at least nine coordinates decrease and nine increase. This bound is tight: the degree-31 polynomial product of (X-x) for x=1..31 differs from the zero polynomial at exactly nine evaluation points. The constant sum alone prevents a distinct codeword from being reachable solely by advancing every coordinate. These are encoding properties only, not unforgeability proofs.

### Interoperability

`src/test/resources/riotq/pmcs-v1.properties` contains full public deterministic fixtures in lower-case hex, and decimal chain positions. The Python reference uses explicit polynomial powers and carryless multiplication/long division independently of the Java arithmetic. Its public deterministic test secrets must never be treated as a wallet key derivation method. `AdversarialTest` verifies the fixture in Java. Java signing is randomized-key functional tested by SelfTest, not deterministic signing KAT tested.

### Security scope

See [initial cryptanalysis](#v02--initial-cryptanalysis). No claimed EUF-CMA proof, post-quantum security level, resistance to side channels, durable key state, wallet protocol, replay protection, address format, standardization or suitability for blockchain consensus. Do not sign real transactions.

## v0.2 — Initial cryptanalysis

### Research question

Can polynomial mirroring deliver a measurable advantage over established constant-sum Winternitz encodings, without worsening security, signature size or cost? Open question. No novelty or superiority established.

### 1. One-time signing security goal

In a one-time existential unforgeability under chosen-message attack (EUF-1-CMA) experiment, the adversary receives the public key, requests at most one classical signature for a message of its choosing, and wins if it outputs a verifying signature for a different message. A quantum version must specify oracle access and adversarial resources, including queries, memory and time. No reduction is provided here. Strong unforgeability (new signature even for the previously signed message) is a separate question.

The directed-distance argument only excludes pure forward-chain advancement from a single honest signature when the two digests differ. It does not exclude digest collisions, alternate chain preimages, endpoint-commitment second preimages, or interactions among these events. Multiple decreasing coordinates do not imply additive security bits.

### 2. Concrete limitation: deliberate reuse

After multiple signatures with a fixed key, the earliest disclosed value in each chain can be advanced independently. A new encoded digest is reachable by forward steps whenever every coordinate is at least the corresponding minimum across the disclosed signatures. For mirrored pairs this means the new evaluation lies in the inclusive interval spanned by the disclosed evaluations at that point. The reference reproduces this behavior only against public synthetic keys and messages.

Observed deterministic experiment: 16 exposed signatures, 22 target candidates until a new message's reachable signature was constructed. The independent Python verifier and existing Java verifier both accept it. This is a demonstration of failure under prohibited reuse, not a break of the intended one-time security model. These fixed inputs are not a statistical estimate, and 16 is not a safe reuse threshold. Even two signatures violate the assumption. The production-facing Java signer rejects a second signing call on the same live object; that guard is not durable wallet state.

### 3. Generic quantum collision ceiling

For an ideal 256-bit message hash, generic quantum collision algorithms can have query complexity on the order of 2^(256/3), about 2^85.3, under suitable ideal-oracle and resource assumptions. Since the salt is public before the adversary chooses its signing query, a digest collision allows a signature for one message to verify for another. This is a generic query-model attack path, not a concrete estimate of practical quantum hardware costs. A 128-bit quantum collision-security target cannot be justified by the existing digest width alone. A wider message digest would require a new encoding and parameter analysis, and would not by itself establish the target.

### 4. Implementation and operational limitations

- SHA-256 is supplied by the Java cryptography provider; the composition and arithmetic are custom. No cryptographic library is embedded.
- No persistence, anti-rollback mechanism, backup policy, crash-consistent key allocation, or signing-state transfer. Never reuse a key after restoring any state.
- Java memory erasure is best effort; runtime allocations and provider internals are not audited. Mutable input arrays must remain stable during operations.
- Fixed-size input rejection is implemented, but no network or transaction parser is specified. No denial-of-service benchmark or side-channel evaluation.
- Public key commitment and message hash have different security roles; analyze them separately. No independent audit or formal proof.

### 5. Next gates

1. Specify an adversarial model and derive explicit security bounds (or reject the candidate).
2. Compare directed-distance properties to Bos-Chaum constant-sum encodings, WOTS+ and WOTS+C. Investigate prior art on Reed-Solomon-like evaluation encodings and antichains.
3. Evaluate digest-width changes and alternative encodings with honest byte/cost accounting. Do not truncate chain outputs merely to hit the signature-size target.
4. Only after a justified primitive, investigate many-time signing and durable state. Standard hash-based signatures already use Merkle trees; a tree wrapper alone is not a novel construction.

### Reading

- NIST SP 800-208: https://csrc.nist.gov/pubs/sp/800/208/final
- RFC 8391 (XMSS): https://www.rfc-editor.org/rfc/rfc8391
- RFC 10033 (state and backup management): https://www.rfc-editor.org/rfc/rfc10033
- Improving Hash-Based Signature Schemes: From Theory to Practice: https://doi.org/10.1007/978-981-96-1218-5_21
- SPHINCS-alpha: https://opencryptology.org/2022/059
- Brassard, Høyer and Tapp, Quantum Algorithm for the Collision Problem: https://arxiv.org/abs/quant-ph/9705002

## v0.3 — Mathematical parameter study

Status: research only. No wire-format or Java implementation changes. No security proof, claimed novelty, or production suitability. This report studies independent forward-only hash chains; it does not rule out other cryptographic constructions.

### Threat model and digest width

The existing PMCS-v1 public salt is known before the adversary requests its one classical signature. If the adversary finds two distinct messages with the same salted digest, it can request a signature for one and reuse it for the other. In an ideal hash oracle model the generic quantum collision algorithm uses on the order of 2^(b/3) queries for b-bit outputs. For b=256 this is approximately 2^85.33; b=384 raises the exponent to 128. These are query estimates under idealized resource assumptions, not hardware estimates or security proofs. A wider digest addresses only this attack route. Chain preimages, commitments, multi-target effects, the choice of adversarial model and proof losses still require analysis.

### Directed-distance lemma

Let k be the number of byte coefficients, and t distinct GF(256) evaluation points, with 1 <= k <= t <= 256. Two distinct coefficient vectors differ by a nonzero polynomial of degree at most k-1. Thus at least t-k+1 evaluation positions differ. Each mirrored pair contributes exactly one decrease and one increase when its evaluation differs. The minimum directed distance is therefore t-k+1 (tight for arbitrary digests, by a polynomial with k-1 selected roots). The lemma does not multiply security exponents by the number of decreasing coordinates. It only constrains pure forward advancement of a previously disclosed signature.

For k=48 (384 bits), t=56 preserves the original minimum directed distance of nine. With 32-byte chain blocks and 256 positions per chain, this would require 112 blocks = 3584 signature bytes and 56*255 = 14280 chain transitions each for signing and verification. Key generation takes 28560 transitions. This is a hypothetical parameter variant, not implemented or assigned a security level; a new version would require domain separation and new test vectors. A 32-byte commitment and chain outputs are not independently justified here.

### Capacity of forward-only chains

Suppose a digest is injectively mapped to n independent chain positions, each in {0,...,w-1}. A forward-only forgery is excluded at the encoding level if distinct codewords are incomparable in the coordinatewise partial order. Such a set is an antichain. Products of equal finite chains have maximum antichain size given by the central rank, as established for this signature setting in Revisiting the Constant-sum Winternitz.

Let S=floor(n*(w-1)/2). The central rank has size equal to the coefficient of x^S in (1+x+...+x^(w-1))^n, calculated exactly by inclusion-exclusion:

A(n,w) = sum from j=0 to min(n,floor(S/w)) of (-1)^j * C(n,j) * C(S-j*w+n-1,n-1).

An injective antichain encoding of all b-bit strings requires A(n,w) >= 2^b. The accompanying Python study uses integer arithmetic for this decision; floating point is used only for displaying log2 capacities. Small grids are exhaustively enumerated to verify the coefficient formula. The published maximum-antichain theorem is not proven by these tests.

Assuming 32 bytes per chain value and no overhead, 384-bit digests with w=256 need at least 50 chains (1600 bytes). A central constant-sum encoding at those dimensions uses 6375 chain transitions in each direction. This is a capacity result, not a practical implementation, and does not guarantee efficient encoding, distance nine, or unforgeability. At w=8192, 31 chains are combinatorially sufficient (992 bytes), but central-rank signing and verification each take about 127000 transitions, excluding encoding, commitment, and protocol overhead. Such a design requires a new chain-index format, because PMCS-v1 uses one-byte step indices. The table in TEST-RESULTS-v0.3.txt compares other dimensions.

The 1024-byte cap allows at most 32 full blocks; with w=256 even the raw position space is only 2^256 before restricting to an antichain. PMCS mirrored pairs have further redundancy: with 32 chains, only 16 independent field evaluations, or at most 128 bits at w=256. Therefore the proposed target cannot be reached by merely changing evaluation points or widening the digest within PMCS-v1's format. This is not a universal lower bound on signatures or on schemes with different digest assumptions or formats.

### Next research decision

Retain PMCS-v1 as a baseline. Compare a 384-bit mirrored candidate and an efficient central-rank encoding reference, explicitly crediting prior art. Measure encoding overhead and chain work, then investigate whether imposing a directed-distance constraint yields any measurable benefit beyond known constant-sum designs. No claim of originality for central-rank encoding. Do not select production parameters or design wallets until the security model and cryptanalysis justify it.

### References

- Brassard, Hoyer, Tapp, Quantum Algorithm for the Collision Problem: https://arxiv.org/abs/quant-ph/9705002
- Revisiting the Constant-sum Winternitz: https://eprint.iacr.org/2023/850
- Existing RIOT-Q specification: #pmcs-v1-specification

## v0.4 — CS384 and PG384 specification

Status: experimental, unaudited, strictly one-time. Not compatible with PMCS-v1. No security level is established. This document fixes a reproducible research format, not a standard. All algorithms are independently implemented for this project; the mathematical ideas draw on prior art. No use with real assets.

### Parameters

| Profile | ID | Digest | Chains | Chain bytes | Signature bytes | Directed distance lower bound |
|---|---:|---|---:|---:|---:|---:|
| CS384 | 1 | SHA-384 | 50 | 32 | 1600 | 1 |
| PG384 | 2 | SHA-384 | 70 | 32 | 2240 | 2 |

All chains have 256 positions (0..255). Public key = 32-byte random salt followed by a 32-byte commitment. Profile ID is external metadata; caller must select it explicitly. There is no self-describing wire envelope, blockchain serialization or persistent private-key format. All indices and tags below are unsigned single bytes. Concatenation is denoted by ||.

### Domain-separated hashes

D = hex 52510004. For profile p, tag t, and 32-byte salt S, prefix B(t) = D || byte(p) || byte(t) || S.

- Message digest d = SHA-384(B(1) || message).
- Chain transition F(i,j,v) = SHA-256(B(2) || byte(i) || byte(j) || v), for i in [0,n-1] and j in [0,254].
- Commitment C = SHA-256(B(3) || endpoint[0] || ... || endpoint[n-1]).

Hash functions use the Java standard provider. Neither SHA algorithm is a RIOT-Q invention. No third-party runtime dependency is used. Domain separation distinguishes operations, profiles and the v1 construction.

### Exact central-rank encoding

For n chains and T=floor(n*255/2), define A(k,s) as the number of k-tuples in [0,255] summing to s. A(0,0)=1, A(0,s)=0 otherwise; A(k,s)=sum_{v=0..255} A(k-1,s-v), with negative sums zero. Lexicographically order all n-tuples with sum T (first coordinate most significant). Interpret input bytes as an unsigned big-endian integer r. Return the zero-based r-th tuple, by iterating candidate values in ascending order, counting suffixes and subtracting skipped counts. Java uses sliding-window dynamic programming; Python test vectors use inclusion-exclusion. The used ranks are a prefix of the full space; this causes significant position bias and is intentionally not claimed secure.

CS384 applies this encoder to all 48 digest bytes with n=50 (T=6375). Capacity is at least 2^384, while n=49 is insufficient for this construction.

PG384 interprets the 48 digest bytes as ascending coefficients of a degree-at-most-47 polynomial over GF(256), modulus 0x11d. Evaluate at field elements 1..56 in order. Partition the 56 evaluations into seven consecutive groups of eight bytes. Encode each group independently with n=10 (T=1275), and concatenate the seven vectors in order. Each group has capacity at least 2^64. Total position sum is 8925.

### Key generation, signing, verification

Generate S and n independent 32-byte chain seeds with SecureRandom. Compute each chain endpoint by applying F at j=0..254. Public key is S || C. Sign only once: encode d to positions a; output, in chain order, the value reached after transitions j=0..a[i]-1 from seed i (zero transitions if a[i]=0). Consume the in-memory key before generating the signature and overwrite retained seed arrays on exit (best effort, not guaranteed JVM erasure). Verify exact lengths, recompute positions, advance signature blocks from j=a[i] to 254, and compare the resulting commitment to C. A valid signature requires equality. Caller must not mutate input arrays during an operation. The in-memory key guard is not durable state management. No key import/export is provided.

Key generation requires n*255 chain transitions; signing requires sum(a); verification requires n*255-sum(a). These counts exclude digest, commitment, encoding and allocation overhead. They do not imply constant time. No production constant-time or memory-erasure guarantees.

### Encoding-level lemma

Distinct equal-sum tuples are incomparable coordinatewise: if every coordinate of one were >= the other, equality of sums forces equality everywhere. CS384 is injective on 384-bit digests, so distinct digests require at least one decrease and one increase. For PG384, distinct polynomials differ at >=56-47=9 evaluation points, since a nonzero polynomial of degree <=47 has at most 47 roots. Nine differing evaluations occupy at least two groups of eight, and each changed group has one or more decreases and increases by injectivity and equal sums. Thus PG384 requires at least two decreases and two increases in either direction. This is a lower bound, not a proven tight bound on chain distance, and not a security exponent or unforgeability proof.

### Prior art

Constant-sum encoding is established research (Bos and Chaum, 1992; Bienstock, Escudero and Polychroniadou, Revisiting the Constant-sum Winternitz One-time Signature with Applications to SPHINCS+ and XMSS, https://eprint.iacr.org/2023/850). PG384 is an experimental combination of polynomial evaluations and grouped constant-sum encoding. No claim of global novelty or superior security is made. NIST SP 800-208 (https://csrc.nist.gov/pubs/sp/800/208/final) describes standardized stateful hash-based signatures and the importance of key state. RIOT-Q is not a NIST-approved scheme.

## v0.4 — Comparative cryptanalysis

### Size and work

| Profile | Digest bits | Signature B | Public key B | Keygen transitions | Sign / verify transitions | Directed decreases >= |
|---|---:|---:|---:|---:|---:|---:|
| PMCS-v1 | 256 | 2560 | 64 | 20400 | 10200 | 9 |
| CS384 | 384 | 1600 | 64 | 12750 | 6375 | 1 |
| PG384 | 384 | 2240 | 64 | 17850 | 8925 | 2 |

CS384 is a 37.5% signature reduction and PG384 a 12.5% reduction relative to v1. The profiles are not security-equivalent. PG384 has a weaker encoding-distance lower bound than v1, despite a wider digest; it offers a stronger lower bound than the CS384 comparator. It is not shown to outperform existing schemes. None meets the 1024-byte target. The 8192-position candidate is deferred because of high chain work and a new index format.

### Known limitations and research questions

1. Lexicographic rank-prefix bias: using ranks 0 through 2^384-1 out of the full central rank restricts the first CS384 coordinate to 0..5. For each PG384 group, ranks 0 through 2^64-1 restrict the first coordinate to 0..2. These bounds follow from the first-coordinate values of rank zero and the last used rank and lexicographic order. This is not a demonstrated forgery but makes distribution and effective chain exposure explicit. Future work should analyze alternative encoders and chosen-message security; uniformizing marginals alone is not a proof.
2. SHA-384 message digests raise the ideal generic quantum collision query exponent from ~85 to 128 relative to 256-bit message digests, but chain and commitment outputs remain 256 bits. Multi-target attacks, security reductions, adversarial quantum queries, and alternative commitment openings are not analyzed. Do not equate wider digest with 128-bit overall quantum security.
3. Key reuse remains prohibited. The v1 synthetic reuse experiment reproduces; no quantitative reuse threshold is established for either new profile. In-memory synchronization cannot prevent duplication or rollback across processes or backups.
4. Exact encoding uses variable-time BigInteger operations; hash-chain paths and JVM behavior have not been hardened. Fixed aggregate transitions do not establish constant-time behavior.
5. No formal EUF-CMA proof, independent review, reproducible timing benchmark, wallet persistence, replay protection, chain identifier binding, network integration or resource-exhaustion evaluation. Message bytes are generic. Profiles are external metadata and public keys have no wire-format version field.
6. The test vectors are generated in a separate Python implementation using inclusion-exclusion and polynomial reduction, and checked by Java. This is functional cross-checking, not independent third-party review.

### Next milestone

Analyze the rank-prefix bias and possible alternatives, formalize the security model (including quantum queries and commitment security), compare against WOTS+/constant-sum prior art under the same assumptions, and investigate whether grouping improves an actual provable bound. Do not optimize the 1 KB target at the expense of justified security. No production use.

## v0.5 — Rank-spread encoding and wide commitments

### Exact rank spreading (RSE)

Let `n` be the number of chains, `T=255`, `S=floor(nT/2)`, and `C` be the number of length-`n` digit vectors in `[0,T]` whose sum is `S`. Let `D=2^b`, where `b` is the input width. Require `C >= D`. Use the same exact lexicographic unranking as v0.4, but select rank

```
R(r) = floor((2r+1) C / (2D)),   0 <= r < D.
```

This selects one midpoint per equal-width interval in rank space. Because `C/D >= 1`, the selected ranks strictly increase; all lie in `[0,C)`. Thus the map is injective and preserves the constant sum and the existing lower bound on directed decreases. No floating-point arithmetic, rejection loop or modular reduction is used in this encoder.

Inverse validation: given a codeword, compute its lexicographic rank `y`, let `r=max(0,ceil((2Dy-C)/(2C)))`, and accept only if `r<D` and `R(r)=y`. The inverse is used by tests, not by signature verification.

For an integer boundary `0 <= t <= C`, the exact number of selected ranks strictly below it is

```
N(t) = clamp(ceil((2Dt-C)/(2C)), 0, D).
```

This follows from `floor((2r+1)C/(2D)) < t` iff `(2r+1)C < 2Dt`. For any contiguous integer rank interval `[a,z)`, `N(z)-N(a)` differs from `D(z-a)/C` by strictly less than one count (subtract the two ceiling rounding errors). In lexicographic order, each fixed prefix forms a contiguous interval, so this bounds the absolute probability discrepancy of each prefix by `1/D` under uniform inputs. The bound is relative to the **uniform distribution over all central-layer codewords**, not independent uniform chain digits. Arbitrary events are not necessarily contiguous. It does not imply a small total variation distance for the complete codeword distribution; only `D` of `C` codewords are selected. Nor does it prove resistance to chosen-message search, correlated groups or quantum queries.

### Exact first-coordinate comparison

| Encoder | Input bits | v0.4 supported values | v0.5 supported values |
| --- | ---: | ---: | ---: |
| Central, 50 chains | 384 | 6 / 256 | 256 / 256 |
| Group, 10 chains | 64 | 3 / 256 | 256 / 256 |

These are exact counts over the entire input rank space, computed with integer arithmetic, not sampled estimates. In each polynomial group the 8 evaluations are jointly uniform if the 48 coefficients are uniform: evaluation at eight distinct points is a surjective linear map over GF(256). Different groups are not jointly independent because they share the same polynomial. Real chosen-message inputs need not behave like independently uniform digests. The measured improvement is an encoding property, not evidence that forgery costs have increased.

### Wire specification

Use `P = 52 51 00 05 || u8(profile) || u8(tag) || salt`, with a 32-byte public random salt; `||` denotes concatenation and `u8` is a single unsigned byte. Profile identifiers: BCS384=1, BPG384=2, BPG384_WIDE=3. All profiles use SHA-384 for message digests. Let `H=SHA-256` for IDs 1 and 2, or SHA-384 for ID 3; `L=32` or `48`, respectively.

- Digest: SHA-384(`P(tag=1) || message`). Messages are raw bytes, with no transaction serialization implied.
- BCS384: interpret the 48 digest bytes as an unsigned big-endian integer, spread with `n=50,b=384`, then unrank.
- BPG384 / BPG384_WIDE: as v0.4, interpret digest bytes as ascending polynomial coefficients in GF(256), modulus `0x11d`; evaluate at integers 1 through 56, split into seven consecutive groups of eight bytes, interpret each group as an unsigned big-endian integer, spread with `n=10,b=64`, then unrank and concatenate. A degree-at-most-47 nonzero difference polynomial has at most 47 roots; at least nine evaluations differ, hence at least two groups differ. Each changed group gives at least one decrease and one increase.
- Key generation: sample independent `L`-byte chain starts and 32-byte salt with `SecureRandom`. For chain index `i` and transition index `j` from 0 to 254 inclusive, update `v = H(P(tag=2) || u8(i) || u8(j) || v)`. Public key = `salt || H(P(tag=3) || endpoint[0] || ... || endpoint[n-1])`.
- Signing: consume the key once, output the concatenated chain values at the encoded positions (0 denotes the start). Mark used before work and attempt to erase starts in a finally block. The synchronized in-memory guard is not durable state.
- Verification: require the explicit profile and exact lengths, recompute positions, advance each signature block from its position to 255, recompute the commitment and compare using `MessageDigest.isEqual`. Invalid lengths/nulls are rejected. There is no self-describing wire envelope; profile selection is the caller's responsibility. The new domain separates v0.5 from v0.4 even for identical sizes. Earlier source and formats are unchanged.

Transition counts remain fixed by constant sums; runtime is not fixed because encoding, allocations and JVM execution are variable. The wide profile uses 50% more signature bytes than BPG384 and a public key 16 bytes larger. It has the same number of transitions, but uses SHA-384, so equal runtime must not be assumed.

### Security-model refinement and open obligations

Research goal: one-time existential unforgeability under chosen-message attack (EUF-1-CMA): the challenger generates a fresh key, gives the adversary its public key, answers at most one classical signing request, and the adversary wins by producing an accepted signature on a distinct message. A quantum extension should specify quantum computation and, in an idealized random-oracle analysis, quantum superposition queries to the modeled hash; the signing request remains classical. Real SHA-2 is not a proven random oracle. Strong unforgeability, multiple keys, multiple targets and quantum signing queries are separate goals, not assumed results.

The encoding lemma prevents forging **only by advancing the actual disclosed chain values** for a distinct digest. A full proof must additionally handle distinct messages with equal digests, alternative chain preimages or merges, alternative endpoint vectors with matching commitments, adversarial query budgets, public salts and multi-target effects. Polynomial distance does not justify multiplying independent inversion costs; no such lower bound has been proved. A wide 384-bit output increases the idealized generic collision query exponent from roughly 85 to 128, and the preimage query exponent from 128 to 192, compared to a 256-bit output. Those are generic ideal-hash estimates, not an attack cost against this construction or an established security level. Neither a generic collision nor the existence of a short digest alone proves a particular forgery. Addressing commitment width is one precaution, not a security proof. No practical quantum-resistance measurement is claimed.

### Reproducibility and next gate

`V05Test` checks exhaustive small rank spaces, exact production first-coordinate counts and discrepancy bounds, inverse encoding, invalid ranks, a polynomial with exactly 47 evaluation roots, directed-distance examples, independent Python fixtures, tampering, profile separation and single-use guards. `tools/v05_vectors.py --check` reproduces public synthetic fixtures by an inclusion-exclusion counting implementation (Java uses a sliding-window dynamic program). These fixtures deliberately contain publicly predictable test key material and must never protect funds. All 3,067 checks passed on Java 21; Java 25 and the actual GitHub repository have not been tested here. Raw results: `research/TEST-RESULTS-v0.5.txt`.

Next: benchmark time, memory and bandwidth fairly against prior art, investigate adversarially selected digests and refine the formal reduction. Do not select a production profile on the basis of first-coordinate support alone. No reusable wallet, transaction protocol, or 1 KB signature is delivered in this milestone. Originality of the specific rank-spread/grouping combination is not established.

## v0.6 — Performance benchmarks

### Scope and methodology

`dev.staticriot.riotq.v06.Benchmark` is a dependency-free, single-thread exploratory benchmark (not JMH). It measures all six RIOT-Q profiles and JCA Ed25519; ML-DSA-44/65/87 are included automatically if the installed JCA providers support their names (standard JDK 24+, including JDK 25). It uses the JDK's implementations strictly as comparators, not in RIOT-Q itself. No production signing code or wire format changed. Ed25519 is a classical comparison, not a post-quantum candidate. ML-DSA is standardized under FIPS 204; RIOT-Q has no established security level. No comparisons at equivalent security or key lifetime are implied.

Each sample generates a fresh key, signs once and verifies the result. The public-key retrieval/encoding and API wrapper construction are included in key generation. For JCA algorithms the benchmark creates a new KeyPairGenerator for each key and new Signature instances for sign and verify; the provider lookup is included. Verification uses the in-memory public-key object for JCA, whereas RIOT-Q accepts its raw public-key bytes. No network, disk, consensus, transaction serialization or key-decoding latency is measured. All profiles receive the same deterministic synthetic message per sample, with independently generated random keys. Warmup samples are discarded; profile order rotates each iteration. A separate positive/modified-message smoke check runs before the timed loop. Timing uses `System.nanoTime`; p50 and p95 use nearest-rank percentiles. Allocation counts use the optional HotSpot thread allocation counter, and `-1` means unavailable. Allocated bytes are cumulative heap allocation traffic, not retained heap, peak memory, RSS or secret memory exposure. The benchmark excludes measurement logging from the operation timings. GC/JIT/scheduling still affect the numbers. It does not measure constant-time behavior, energy or multithread throughput.

### Run the benchmark

In IntelliJ, open `Benchmark.java`, run its main method, and set program arguments in Run → Edit Configurations if desired. Set the working directory to the project root and use the test classpath. Arguments in order: warmup iterations per profile, measured samples per profile, message bytes, output directory. Defaults are `20 100 256 target/benchmarks`. Limits: 0–10,000 warmups; 1–10,000 samples; 8–1,048,576 message bytes. Each run overwrites the three report files in its chosen directory; use a different directory per run.

PowerShell, after Maven `test-compile` or `package`:

```powershell
java -Xms512m -Xmx512m -cp "target/classes;target/test-classes" dev.staticriot.riotq.v06.Benchmark 20 100 256 target/benchmarks
```

Bash, after Maven `test-compile` or `package`:

```bash
java -Xms512m -Xmx512m -cp 'target/classes:target/test-classes' dev.staticriot.riotq.v06.Benchmark 20 100 256 target/benchmarks
```

If you compiled manually to `out`, substitute `out` for the classpath. Run on JDK 25 to enable ML-DSA comparisons if the providers are available. For more credible comparisons repeat in fresh JVMs, increase warmup and measurement counts (e.g. `100 500 256`), keep heap/CPU settings consistent, and record CPU model, JVM/provider versions and system load. Try 32-byte, 256-byte and 1,024-byte messages in different output directories. Do not benchmark live wallet keys or transactions.

Reports: `samples.csv` (one measured sample per row), `summary.csv` (p50/p95 timing in ns, median allocation bytes, and payload bytes for 1,000 transactions), `environment.txt` (runtime, options, provider and skip information). The output contains no keys or signatures. Source for the example below: [`research/v06-reference/summary.csv`](research/v06-reference/summary.csv), [`samples.csv`](research/v06-reference/samples.csv), [`environment.txt`](research/v06-reference/environment.txt).

### Reference results — single exploratory Java 21 run

Linux x86-64 virtualized host, AMD EPYC 9V74 CPU as reported by container, OpenJDK 21.0.12.1, G1 GC, 512 MiB fixed heap, 20 warmups and 100 measured iterations per profile, 256-byte messages, seven profiles (700 measured samples). ML-DSA was unavailable and skipped; no measured ML-DSA timings are claimed. Results vary by hardware and provider. All times are milliseconds.

| Profile | Keygen p50 / p95 | Sign p50 / p95 | Verify p50 / p95 | Sign alloc p50 (bytes) | Signature bytes | Public-key bytes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| PMCS-v1 | 2.981 / 3.981 | 1.455 / 2.006 | 1.428 / 1.923 | 523,616 | 2,560 | 64 |
| CS384 | 1.934 / 2.373 | 1.194 / 1.447 | 1.122 / 1.468 | 847,248 | 1,600 | 64 |
| PG384 | 2.685 / 3.530 | 1.500 / 1.846 | 1.466 / 1.901 | 939,176 | 2,240 | 64 |
| BCS384 | 1.936 / 2.565 | 1.182 / 1.832 | 1.121 / 1.504 | 854,920 | 1,600 | 64 |
| BPG384 | 2.694 / 3.034 | 1.497 / 1.945 | 1.484 / 2.091 | 963,336 | 2,240 | 64 |
| BPG384_WIDE | 4.617 / 6.752 | 2.426 / 3.565 | 2.440 / 4.126 | 1,116,672 | 3,360 | 80 |
| Ed25519 | 0.451 / 0.628 | 0.727 / 1.020 | 0.786 / 1.131 | 15,600 | 64 | 44 |

RIOT-Q public keys are raw format. Ed25519 reports its X.509 SPKI encoding (44 bytes here; the raw key is 32 bytes). JCA ML-DSA also reports SPKI length, not standardized raw key length. Do not compare encoded keys as if they were the same representation. BCS384 and CS384 are close in this particular run; no reliable rank-spread performance improvement is established. BPG384_WIDE is slower and larger here, while its increased hash width is not proof of greater security. Allocation traffic is considerable, motivating future profiling of digest loops and big-integer encoding. No cryptographic optimization is applied in this release.

### Blockchain payload model

Assume exactly one signature and one complete raw public key per transaction, and no Merkle authentication path, script, transaction body, protocol framing or address overhead. Multiply by 1,000 for the illustrative aggregate; decimal MB = 1,000,000 bytes. RIOT-Q still requires fresh one-time keys, so a future many-time architecture will add overhead not captured here. The following reference sizes are raw format for all algorithms (not SPKI):

| Algorithm | Signature (B) | Raw public key (B) | Payload per 1,000 transactions (MB) |
| --- | ---: | ---: | ---: |
| PMCS-v1 | 2,560 | 64 | 2.624 |
| CS384 / BCS384 | 1,600 | 64 | 1.664 |
| PG384 / BPG384 | 2,240 | 64 | 2.304 |
| BPG384_WIDE | 3,360 | 80 | 3.440 |
| Ed25519 | 64 | 32 | 0.096 |
| ML-DSA-44 | 2,420 | 1,312 | 3.732 |
| ML-DSA-65 | 3,309 | 1,952 | 5.261 |
| ML-DSA-87 | 4,627 | 2,592 | 7.219 |
| SLH-DSA-SHA2-128s | 7,856 | 32 | 7.888 |

The standardized ML-DSA/SLH-DSA sizes are specification values, not measured latencies. One-time RIOT-Q profiles and reusable standardized signatures are not security-equivalent. This payload model is not a prediction of transaction fees or actual chain capacity. The CSVs use the actual measured public-key representation instead of raw standardized sizes; hence the Ed25519 CSV total is 0.108 MB, not 0.096 MB.

### Validation and next gate

All preceding Java suites and the Python parameter study passed again. V06Test checks percentile arithmetic, allocation sentinel values, deterministic message fixtures, report row counts, valid signing and modified-message rejection through smoke checks, expected signature sizes and payload arithmetic. The counted checks are bookkeeping assertions, not a measure of cryptographic strength. 234 checks passed with seven providers; the total is provider-dependent. Reference logs are in `research/TEST-RESULTS-v0.6.txt`. Java 25, Maven execution, GitHub CI and the maintainer's current checkout have not been verified here. Before many-time wallet research, prioritize formal one-time security analysis and measure authentication-path overhead; do not infer security from speed. All current profiles remain experimental and one-time only.

## v0.7 — Stateful Merkle wallet

### Purpose and scope

RIOT-Q Merkle is an experimental finite-capacity many-time wrapper using BPG384_WIDE for every leaf, SHA-384 for Merkle hashes, and HMAC-SHA384 for deterministic key derivation and journal authentication. Merkle signature architectures and monotonic state management are established concepts (XMSS, LMS), not claims of RIOT-Q originality or standards compliance. Security of the composition depends on the still-unproven underlying one-time scheme, the hash/PRF assumptions, the number of keys and state integrity. No production or real funds.

### Wire format and mathematical specification (RQW1)

All byte sequences below are concatenated; `u8` is a single byte, `i32` a four-byte big-endian signed integer (nonnegative unless stated). `D = ASCII("RQW1")`, `H = SHA-384`, `M(K,x) = HMAC-SHA384(key=K, message=x)`. Heights `h` are 1..8, with capacity `2^h`. A fresh 48-byte random master seed `S` is generated locally. Only BPG384_WIDE is supported by RQW1; other profiles remain accessible via their existing APIs.

- Leaf seed `S_i = M(S, D || 0x04 || u8(h) || i32(i))`.
- Inside `SpreadSignature.deriveForResearch`, derive `M(S_i, hex(525100074403) || i32(j))`. The first 32 bytes at `j=0` are the v0.5 salt; the full 48 bytes at `j=1..70` are the chain seeds. The v0.5 chain, digest, encoding and public-key commitment format are unchanged. This method deliberately recreates keys from repeated seeds: never use the same derived key twice for signing. The random key-generation API remains available. `destroy()` consumes an in-memory object and best-effort clears its secret arrays.
- For leaf public key `pk_i` (80 bytes), `L_0[i] = H(D || 0x01 || u8(h) || i32(i) || pk_i)`.
- For level `l=1..h`, `L_l[j] = H(D || 0x02 || u8(h) || u8(l) || i32(j) || L_(l-1)[2j] || L_(l-1)[2j+1])`.
- Wallet public key `W = D || u8(h) || L_h[0]` (53 bytes, including format and height).
- Bound message `D || 0x03 || W || i32(i) || i32(len(message)) || message`. Message length 0..1,048,576 bytes. This binds the wallet and leaf index but is not blockchain-specific transaction or chain-ID binding.
- Signature `i32(i) || pk_i || ots_signature || sibling_0 || ... || sibling_(h-1)`; `ots_signature` is 3,360 bytes. Each sibling is 48 bytes. `sibling_l = L_l[(i >>> l) XOR 1]`. Verification requires exact lengths, valid magic/height/index, reconstructed root equality and a valid BPG384_WIDE signature on the bound message. Trailing bytes are rejected. Verification is stateless: repeated submission of the same valid message/signature is not prevented; transaction replay protection and leaf-index uniqueness at consensus level are outside this prototype.

| Height | Maximum signatures | Wallet public key (B) | Signature incl. leaf key/path (B) | Total if wallet key also sent (B) |
| --- | ---: | ---: | ---: | ---: |
| 1 | 2 | 53 | 3,492 | 3,545 |
| 2 | 4 | 53 | 3,540 | 3,593 |
| 4 | 16 | 53 | 3,636 | 3,689 |
| 6 | 64 | 53 | 3,732 | 3,785 |
| 8 | 256 | 53 | 3,828 | 3,881 |

These are exact wire sizes, not security-equivalent comparisons to standardized signatures. Each failed reservation may reduce the actual remaining capacity. Initial generation and reopening regenerate every leaf commitment, cost O(2^h) one-time key generations and keep the public tree in memory. This is intentionally bounded; a scalable tree traversal and wallet migration are future work.

### Persistent state, checkpoint contract and failure model

The directory must be new at creation. `wallet.bin` = `D || u8(h) || u8(mode) || S || root`, 102 bytes; mode is 0 (local-only) or 1 (external checkpoint required). **The seed is plaintext. Do not copy, synchronize, commit, or share wallet directories.** Use disposable synthetic data only. No file permission enforcement, at-rest encryption, secure hardware, seed export/recovery workflow or secure erasure is included. `state.log` begins with `M(S, D || 0x05 || u8(mode) || W || i32(-1))`. A reservation for leaf i appends `i32(i) || M(S, D || 0x06 || u8(mode) || W || i32(i))`. Records are 52 bytes; the valid journal must be contiguous from zero and have an authenticated 48-byte header. All records are validated on opening and before reservation; corrupted, partial, missing or nonsequential journals are rejected. Authentication assumes the seed stays private; a seed compromise destroys this protection and all leaf security.

A JVM-wide monitor serializes cooperating library instances, and an exclusive OS file lock protects the same journal against cooperating processes. The signer validates the local journal, checks the external counter if required, appends the next record, invokes `FileChannel.force(true)`, then calls the external checkpoint's atomic `reserve(W,i)` if enabled. Only after these steps does the signer derive and use the leaf key. It self-verifies before returning. No implicit recovery, retry with the old index, or reset is implemented. An unsuccessful external update leaves the local index burned; any mismatch freezes future signing. If creation is interrupted, the new directory may contain incomplete state and must be abandoned. Filesystem directory-entry durability is platform-dependent; force and advisory locks are not protection against hostile filesystem operations, broken storage, network filesystem semantics, file replacement or power-loss behavior. Actual power-loss tests and broader cross-process lock stress tests remain pending; v0.7.1 exercised two cooperating JVMs.

Local-only mode does **not** prevent rollback to a complete earlier valid journal, deletion/restoration of the entire directory, or two copied wallets. The test deliberately demonstrates valid-prefix rollback by reading the old index, without generating a reused signature. In checkpoint mode the application must enroll the wallet key at zero exactly once and use an independently durable, atomic compare-and-increment service shared by every clone and process. `nextIndex(W)` must fail for unknown IDs; `reserve(W, expectedIndex)` must fail unless the counter equals expectedIndex and must persist its increment before returning. Callbacks must not re-enter wallet operations. Never restore the checkpoint together with the wallet. No production backend is included: the test uses an in-memory mock with atomic CAS semantics, which is not independently durable. Real rollback resistance is therefore not established. A mismatched checkpoint or journal requires freezing the wallet, not resetting either side. For background see RFC 8391, RFC 10033 and NIST SP 800-208.

### Java API (synthetic research only)

```java
import dev.staticriot.riotq.v07.MerkleWallet;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;

// A fresh disposable directory, outside the Git repository; not a real wallet.
Path folder = Path.of(System.getProperty("java.io.tmpdir"), "riotq-synthetic-demo-unique");
byte[] message = "synthetic transaction A".getBytes(StandardCharsets.UTF_8);
try (var wallet = MerkleWallet.create(folder, 2, false)) {
    byte[] publicKey = wallet.publicKey();
    byte[] signature = wallet.sign(message, null); // local-only mode; rollback unsafe
    System.out.println(MerkleWallet.verify(publicKey, message, signature));
    System.out.println(wallet.nextIndex(null)); // 1
}
try (var wallet = MerkleWallet.open(folder)) {
    byte[] second = "synthetic transaction B".getBytes(StandardCharsets.UTF_8);
    byte[] signature = wallet.sign(second, null);
    System.out.println(MerkleWallet.verify(wallet.publicKey(), second, signature));
}
```

Delete the synthetic folder after experimentation, never commit it. The `Checkpoint` interface is intentionally unimplemented for production. A future blockchain test harness must define a canonical transaction representation, network/domain identifiers, replay rules, exhaustion/migration and wallet recovery before integration.

### v0.7 regression results and optimization

`V07Test` passed 129 checks on Java 21. Tests cover a byte-for-byte independent Python public synthetic fixture, derived keys, reopen/continue, concurrent local instances, journal lock contention, exhaustion, corrupted/partial/missing journals, malformed signatures and paths, wrong wallet and message, checkpoint mode enforcement, rollback and stale copies with the simulated checkpoint, and a failed checkpoint CAS. The full recorded Java 21 and Python suite total is 9,343 checks. Counts are not measures of security. Use `py -3 tools/v07_vectors.py --check` or `python3 tools/v07_vectors.py --check` for the additional independent public fixture. JDK 25 and Maven execution were not available locally for v0.7; GitHub CI is tests-only. Logs: `research/TEST-RESULTS-v0.7.txt`.

The v0.5 `SpreadSignature.chain` implementation now uses two fixed digest buffers instead of allocating a fresh block every transition. Old v0.5 vectors pass unchanged; the other profile implementations are unchanged. Two sequential 100-sample, 20-warmup benchmark runs on the same OpenJDK 21 host with 512 MiB fixed heap compare original and modified implementations. CSV and environment records: `research/v07-before/` and `research/v07-after/`. The v0.6 harness still measures raw one-time operations, not the new filesystem or wallet wrapper.

| Profile | Median keygen allocations before → after (B) | Median verify allocations before → after (B) | Verify allocation reduction |
| --- | ---: | ---: | ---: |
| BCS384 | 640,792 → 31,208 | 858,008 → 553,408 | 35.5% |
| BPG384 | 896,552 → 43,128 | 970,864 → 544,824 | 43.9% |
| BPG384_WIDE | 1,194,648 → 56,744 | 1,117,360 → 550,784 | 50.7% |

These are allocated bytes, not peak memory. Median verification timings changed from 1.182 to 1.181 ms, 1.571 to 1.534 ms, and 2.747 to 2.585 ms, respectively. Timing gains are exploratory, not statistically established. Separate wallet signing benchmarks must include disk reservation, leaf derivation, OTS key generation, self-verification and optional checkpoint latency.

### Maintainer Windows JDK 25 benchmark (v0.6)

The original supplied `environment.txt`, `samples.csv`, and `summary.csv` are archived in `research/v06-windows-jdk25/`. Windows 11, Eclipse Adoptium 25.0.5.1+2-LTS, 12 available processors, 20 warmups and 100 samples per profile, 256-byte messages. Verified 1,000 unique sample rows and all summary timing percentiles and allocation medians against raw samples. This is the maintainer's earlier v0.6 result, not a v0.7 benchmark.

| Profile | Keygen p50 (ms) | Sign p50 (ms) | Verify p50 (ms) |
| --- | ---: | ---: | ---: |
| PMCS-v1 | 3.717 | 1.827 | 1.824 |
| CS384 | 2.368 | 1.378 | 1.317 |
| PG384 | 3.308 | 1.795 | 1.774 |
| BCS384 | 2.396 | 1.364 | 1.327 |
| BPG384 | 3.327 | 1.809 | 1.808 |
| BPG384_WIDE | 5.719 | 3.009 | 2.987 |
| Ed25519 | 0.471 | 0.800 | 0.862 |
| ML-DSA-44 | 0.169 | 0.376 | 0.127 |
| ML-DSA-65 | 0.219 | 0.495 | 0.194 |
| ML-DSA-87 | 0.313 | 0.773 | 0.310 |

ML-DSA outperformed the current RIOT-Q prototypes on this machine. Public keys for JCA algorithms in the raw CSV use SPKI encoding. Do not infer security equivalence or compare different environments as controlled speedups.

## v0.7.1 — Merkle validation

This research release adds `dev.staticriot.riotq.v07.MerkleValidation` in test sources. Production library source, signature formats, capacity and security assumptions are unchanged. GitHub CI runs quick validation; releases remain manual.

### Maintainer Windows JDK 25 v0.7 benchmark

The new maintainer benchmark is archived in `research/v07-windows-jdk25/`. The v0.6 harness measures underlying one-time profiles, not the complete wallet. Comparing supplied summary CSV files, the median allocation reductions are:

| Profile | Keygen | Sign | Verify |
| --- | ---: | ---: | ---: |
| BCS384 | 95.17% | 35.21% | 35.09% |
| BPG384 | 95.29% | 44.12% | 43.95% |
| BPG384_WIDE | 94.74% | 51.28% | 50.98% |

The maintainer also reported a successful v0.7 Maven package with 327 provider-dependent benchmark checks and 129 wallet checks. Prior latency measurements are exploratory and do not establish security equivalence.

### Run the tests (Windows / IntelliJ)

Extract the update into the RIOT-Q repository root, replacing README.md, pom.xml and the test-only CI workflow. Reload Maven in IntelliJ, then run Lifecycle → clean and package. The quick suite runs automatically and should report `Passed 184 Merkle validation checks (quick; not a security proof).` Existing suites should still pass. Surefire may report zero JUnit tests; the Exec plugin runs the standalone Java test classes afterward.

From the repository root in PowerShell, after Maven package:

```powershell
java -Xms512m -Xmx512m -cp "target/classes;target/test-classes" dev.staticriot.riotq.v07.MerkleValidation smoke
```

The smoke suite performs full 256-leaf exhaustion, reopen, four-thread signing, two JVM workers, a forced halt after a persisted checkpoint reservation, and 1,000 deterministic single-bit signature mutations. It then performs 32 additional stress signatures and writes benchmark reports. Expected: 2,298 checks.

For extended testing before a manual release, run:

```powershell
java -Xms512m -Xmx512m -cp "target/classes;target/test-classes" dev.staticriot.riotq.v07.MerkleValidation full
```

The full suite replaces the 32-signature smoke stress workload with 10,000 synthetic signatures across 40 independently created wallets. It checks every generated signature and checks that indices are unique within each wallet. It can take substantial CPU/disk time; progress appears every five stress wallets. Do not run smoke and full simultaneously, since they share the report directory. Both use random disposable temporary wallets and remove them at completion; no real wallets should be used. The child JVM in the crash test intentionally exits with code 77, which the parent checks. A full pass is expected to report 22,234 checks; this count is derived from the smoke run, not a locally measured full result.

### Local smoke results (Java 21, Linux)

Quick validation passed 184 checks; smoke validation passed 2,298 checks, including 256-leaf exhaustion, 16 cross-process signatures and 1,000 mutations. The final smoke run measured height-8 initialization at 1.185 s, reopening at 1.101 s, local signing P95 at 10.526 ms and verification P95 at 2.756 ms. Reopening misses the proposed 500 ms target because the current implementation reconstructs the tree. Results are exploratory. The maintainer subsequently completed the Windows JDK 25 full stress run; see the results below.

### Reports and acceptance criteria

The extended modes overwrite their own reports in `target/merkle-benchmarks/`: `environment.txt`, `samples.csv`, `summary.csv`, `stress-results.txt`, `validation-results.txt`. Send these five files for review. The samples file includes nanoseconds and per-thread allocated bytes (`-1` if unsupported). Summary percentiles use nearest rank. Initialization and reopen are single observations at heights 1, 4 and 8; signing and verification use 2, 16 and 32 samples at those heights. Checkpoint signing uses 32 observations at height 5. There is no separate benchmark warmup. These are exploratory measurements, not controlled performance claims. `stress-results.txt` includes wall-clock time for the stress loop including wallet creation and verification. Peak heap, isolated Merkle proof timing, standardized XMSS/LMS comparisons and broader fuzzing are not yet measured.

| Acceptance criterion | Expected |
| --- | --- |
| Height-8 exhaustion | 256 valid signatures; 257th attempt and post-reopen attempts rejected |
| Concurrent access | 32 thread signatures and 16 cross-process signatures, each with unique indices within its wallet |
| Crash after checkpoint reservation | Index zero consumed; restart signs with index one |
| Mutated signatures | All 1,000 test mutations rejected |
| Rollback / missing checkpoint | Rejected by the separate file fixture |
| Full stress | 10,000 verified signatures across 40 wallets; zero duplicate indices within each wallet |
| Performance targets | Height-8 init <5 s, reopen <500 ms, local sign P95 <20 ms, verify P95 <5 ms (engineering goals only) |

The checkpoint is a same-host test fixture, not a production monotonic counter. It uses file locks and forced writes but cannot detect rollback of its own file, guarantee power-loss atomicity, or protect across independent machines. The crash test is a single intentional JVM halt after checkpoint CAS, not exhaustive fault injection. The maintainer completed a Windows JDK 25 full run: 22,234 validation checks passed, 10,000 signatures across 40 wallets, zero duplicate indices and zero invalid generated signatures, 274.2261241 seconds. Reports are preserved in `research/v071-windows-jdk25/`. The height-8 init/reopen observations were 1,396.698/1,406.517 ms; local sign P95 20.464 ms and verify P95 2.974 ms. Checkpoint-backed sign P95 28.313 ms was measured at height 5, not height 8. See `research/v071-reference-smoke/` for the locally measured Java 21 smoke run for the included run. Passing these tests does not establish a cryptographic security level or production readiness.

## v0.8 — Offline synthetic test chain

**Research-only.** `dev.staticriot.riotq.v08.TestChain` is a deterministic, in-memory, single-node ledger. It is not a cryptocurrency network. All balances are integer synthetic units with no monetary value. The project creates no tokens on existing blockchains, connects to no wallet services and provides no trading or mining functionality. The existing Merkle wallet API is used unchanged, with BPG384_WIDE underneath. No third-party runtime dependencies are introduced.

### Protocol specification (RQ8)

All integer fields are big-endian. `H(domain, bytes)` is SHA-384 over ASCII `domain`, a zero byte, then `bytes`. Canonical addresses are 96 lowercase hexadecimal characters encoding `H("RQ8/address", walletPublicKey)`. The wallet public key must have the v0.7 RQW1 marker and a tree height between 1 and 8. This format has no human-friendly typo checksum and is not compatible with any external chain.

The chain identifier is `H("RQ8/genesis", namespace || count || allocations)`; namespace is 32 caller-chosen bytes, count is a 4-byte integer, and allocations are sorted by canonical address, each represented by 48 raw address bytes and an 8-byte positive amount. At most 4,096 initial allocations are allowed. The total supply is at most 1,000,000,000,000 synthetic units. The initial tip is `H("RQ8/genesis-tip", chainId)` and height starts at zero. Independent copies with the same genesis reproduce identical chain identifiers. Separate experiments should use different namespaces and distinct wallet seeds.

| Transaction signing field | Bytes |
| --- | ---: |
| Magic `RQT1` | 4 |
| Chain ID | 48 |
| Sender wallet public key | 53 |
| Recipient raw address | 48 |
| Amount (positive signed long, bounded) | 8 |
| Sender nonce (nonnegative signed long) | 8 |
| **Body** | **169** |

`MerkleWallet.sign(body, checkpoint)` signs the body with the next reserved leaf. A transaction wire frame appends a 4-byte signature length and the exact Merkle signature. At height 8 this is 169 + 4 + 3,828 = **4,001 bytes**. The transaction ID is `H("RQ8/transaction", frame)`. Decoding rejects truncation, extra bytes, unsupported key formats and inconsistent lengths. The signature is verified against the canonical body. Signing consumes a leaf even when the ledger later rejects the transaction; never reuse that leaf.

A block is `RQB1` (4) || chain ID (48) || positive height (8) || parent ID (48) || transaction count (4) || ordered frames. Each transaction frame is prefixed by its 4-byte size. A block contains 1–256 transactions and is at most 1,025,392 bytes. Its ID is `H("RQ8/block", blockBytes)`. There is no timestamp, proof-of-work, proof-of-stake, block producer authentication, fee, coin issuance or fork-choice rule. The block hash commits to the whole ordered body; there is no separate transaction Merkle tree.

### Ledger validation and atomicity

A candidate must extend the current tip and height on the same chain. Each transaction must bind the chain ID, have the exact next sender nonce (initially zero), have sufficient balance, use a distinct recipient, present an unused in-range leaf index for the sender wallet, and pass Merkle signature verification. The ledger executes transactions in block order on a private copy of account balances, nonces and spent-leaf sets. If any transaction fails, nothing is committed; if all pass, the updated accounts, height and tip are committed together in memory. The total synthetic supply is conserved. Nonces and leaf-use records prevent replays on the accepted local chain history only. They do not prevent an unsafe signing wallet from exposing reused leaves off-chain, on another chain or on another branch. This is not a substitute for an independently durable signing checkpoint. A rejected or abandoned transaction still consumes the original wallet index.

### Tests and benchmark

Maven `test` and `package` run `dev.staticriot.riotq.v08.V08Test`, which uses disposable randomly generated wallets. The reference Java 21 run passed 68 ledger checks: canonical round trips, signature mutation rejection, wrong chain/parent/height, insufficient balance, atomic failed-block rejection, nonce replay, valid but repeated leaf rejection using a synthetic clone, deterministic replica state, and supply conservation. All seven previous Java suites and the Python parameter/vector checks passed. Maven itself and Java 25 were not available in the local reference environment for this update. The maintainer subsequently completed the 100- and 256-transaction benchmarks on Windows JDK 25; the full v0.8 Maven regression log has not yet been reviewed. The previous Windows full Merkle stress run is preserved separately and was not rerun here.

After Maven package, run in PowerShell from the repository root:

```powershell
java -Xms512m -Xmx512m -cp "target/classes;target/test-classes" dev.staticriot.riotq.v08.ChainBenchmark 100
```

The benchmark creates two disposable local-only wallets, signs sequential transfers of one unit, encodes one block, decodes it and applies it to the ledger. It asserts final sender balance zero, recipient balance equal to the transaction count, the next nonce and height. No real funds or live wallets are involved. Try 100 or 256 (maximum). The harness writes `target/chain-benchmarks/environment.txt`, `samples.csv`, and `summary.txt`; each run replaces these reports. Preserve them before Maven clean. Wallet setup is not included in the signing sum; signing includes local reservation, signature creation and self-verification. Apply includes signature verification, ledger transition and block hashing but excludes parse, signing, wallet initialization, disk persistence, networking and consensus. This is a single-block exploratory measurement with no dedicated warmup; no claim of actual blockchain TPS is made.

Reference run: Java 21, Linux, four logical processors, 512 MiB heap; 100 transactions, 400,612-byte block, signing sum 1.328173 s, decode 6.715 ms, apply 494.446 ms, measured offline application rate 202.247 tx/s; final balances 0 and 100. Raw reports are in `research/v08-reference-100/`. A 256-transaction height-8 block is expected to contain 1,025,392 bytes by the format formula. Timing and allocation vary by machine; this benchmark does not measure peak memory or compare security-equivalent algorithms.

### Windows JDK 25 maintainer benchmarks (v0.8 release)

Both 100- and 256-transaction offline single-block workloads passed on Windows 11, Java 25.0.5.1, 12 logical processors and a 512 MiB maximum heap, using disposable local-only wallets and no dedicated warmup. Raw reports are preserved in [`research/v08-windows-jdk25-100/`](research/v08-windows-jdk25-100/) and [`research/v08-windows-jdk25-256/`](research/v08-windows-jdk25-256/).

| Metric | 100 transactions | 256 transactions |
| --- | ---: | ---: |
| Block size (bytes) | 400,612 | 1,025,392 |
| Signing sum (s) | 1.8783378 | 4.8435078 |
| Decode (ms) | 0.6275 | 1.5557 |
| Apply (ms) | 284.4174 | 743.4716 |
| Signing throughput (tx/s) | 53.239 | 52.854 |
| Offline application throughput (tx/s) | 351.596 | 344.331 |
| Final sender balance | 0 | 0 |
| Final recipient balance | 100 | 256 |
| Result | PASS | PASS |

| Signing latency (ms; nearest rank) | 100 transactions | 256 transactions |
| --- | ---: | ---: |
| Minimum | 17.5088 | 17.7891 |
| P50 | 18.5952 | 18.7380 |
| P95 | 21.0257 | 20.8488 |
| P99 | 24.0787 | 22.4759 |
| Maximum | 24.2727 | 25.2109 |

The two raw CSV files contain 100 and 256 rows respectively, with unique consecutive zero-based indices, a 4,001-byte transaction size in every row, and exact agreement between the summed signing times and the summaries. The application throughput was independently recomputed from the elapsed apply time. Both workloads exceed the proposed local signing P95 target of 20 ms slightly. Application throughput differs by roughly 2.1% between runs; this is exploratory evidence, not a demonstrated scaling law. Each block-size configuration was measured once, so no run-to-run uncertainty or statistically reliable performance improvement is established.

These results confirm execution of the blockchain benchmark on JDK 25, including a full-capacity block, but are not a substitute for a complete Maven regression run. They exclude networking, consensus and persistent ledger storage, do not establish network TPS or security equivalence, and are not evidence of quantum resistance. No new cryptographic implementation or wire-format changes accompanied that v0.8 documentation update.

### Deferred work and release gate

The v0.8 ledger is memory-only and trusts the caller to choose which block to apply. It lacks durable chain storage, peer-to-peer transport, consensus, fork resolution, distributed finality, wallet seed encryption, authenticated Merkle caching, a production checkpoint backend, denial-of-service hardening and independent cryptanalysis. Wallet capacity remains at most 256 signatures, with no automatic key rotation. Do not treat accepting a block as real-world transaction settlement. These are next research objectives, not features of v0.8. No security level has been established.

## v0.8.1 — Infrastructure hardening

### Scope

This version adds optional authenticated encryption of wallet seed and cached tree nodes, a same-host append-only checkpoint journal, an offline persistent block journal, and bounded parallel signature verification. All existing signature, wallet public-key, transaction and block wire formats are unchanged. Legacy wallet create/open methods continue to support plaintext metadata; no automatic migration or fallback is provided. No new custom signature primitive is introduced.

### Encrypted wallet format (RQE1)

`MerkleWallet.createEncrypted(directory, height, checkpointRequired, password)` requires a new directory. `openEncrypted(directory, password)` only reads `wallet.enc`; if both `wallet.bin` and `wallet.enc` exist, opening is rejected. Passwords are caller-owned `char[]` arrays of 12–1024 characters; this is a length check, not an entropy guarantee. The caller should clear the array and use a strong unique passphrase. The implementation uses the Java cryptographic provider rather than custom symmetric encryption.

All integers are big-endian. The 34-byte header is `i32(0x52514531) || u8(height) || u8(mode) || salt[16] || nonce[12]`. Height is 1–8 and mode is 0 or 1. Random salt and nonce come from SecureRandom. Derive a 256-bit AES key using PBKDF2-HMAC-SHA256 with 600,000 iterations. Encrypt the 48-byte seed followed by every 48-byte Merkle node in level order (leaves first, left to right, then parents up to root), using AES/GCM/NoPadding, 128-bit tag, and the complete header as associated data. File = header || ciphertext || tag. At height 8 the file is 24,626 bytes: 34 + 48 + 511 × 48 + 16. The existing authenticated `state.log` is retained; reservation ordering and checkpoint contract are unchanged.

Opening checks the format/length, decrypts and authenticates the payload, recomputes all cached internal nodes, constructs the same wallet public root and validates the journal. Leaf public keys are not rebuilt on opening; a signing operation derives the selected leaf again, checks its commitment, and self-verifies before returning. Authentication failure, inconsistent tree, journal corruption and missing state fail closed. There is no password reset, plaintext migration, hardware protection or secure erasure guarantee. Password-guessing resistance depends on password quality and KDF cost; the format is not a claim of 128-bit post-quantum security. The GCM tag is 128 bits. The seed remains in process memory while unlocked. Encrypted metadata is static: copying it with an old valid journal does not prevent rollback.

### Local checkpoint journal (RQC1)

`FileCheckpoint.enroll(path, root)` creates a new file, never overwriting an existing one. Enroll only newly created checkpoint-required wallets before first signing. `new FileCheckpoint(path)` reopens without enrollment. Header = `i32(0x52514331) || walletPublicKey[53]`. Record i = `i32(i) || SHA-384(magic || walletPublicKey || i32(i) || previousDigest)` with 48 zero bytes as the initial previous digest. The file is locked, bounded by wallet capacity, validated in full and appended only if the expected index matches; `FileChannel.force(true)` is called before returning success. Missing, stale, malformed or partially written records are rejected. The digest chain detects accidental corruption, not malicious rewriting: it is unkeyed. This is a local research CAS implementation and requires an independently protected monotonic store for real anti-rollback guarantees. A checkpoint update failure after local reservation freezes the wallet if the states disagree; no unsafe reset or automatic repair is provided.

### Persistent offline ledger (RQL1)

`PersistentChain.create(path, namespace, genesis)` creates a new file; `open` requires the original namespace and genesis map. An exclusive file lock is held for the life of the object. Header = `i32(0x52514c31) || chainId[48]`; each record = `i32(blockLength) || canonicalBlock || blockId[48]`. Length is bounded by the existing maximum block size. The block is validated against an isolated account state, then appended and forced to storage before the in-memory state is published. Invalid blocks do not append. An append/force failure makes that object unusable until reopened and inspected; a partially written journal is rejected, not silently truncated. A fully committed record can be replayed after process failure even if the caller did not receive confirmation. Power-loss guarantees depend on filesystem, device and directory durability; not established across all platforms.

Opening validates the chain identity, each frame, block digest, signatures, parent/height, nonces, balances and accepted Merkle leaves. It replays the entire history sequentially; no snapshot or compaction yet. `openAtTip(path, namespace, genesis, trustedTip)` additionally checks the recovered tip against a separately trusted 48-byte block ID. Valid-prefix truncation is otherwise indistinguishable from an earlier valid ledger. The caller must keep the trusted tip independently of the restored ledger, and resolve crashes or checkpoint mismatches manually; this is not consensus or distributed finality. No P2P networking is supplied.

### Parallel verification

`TestChain.applyParallel(block, workers)` and `PersistentChain.apply(block, workers)` accept 1–32 workers. Validate state transitions in canonical order on a copy, then verify all signatures using a bounded worker pool (one worker uses a direct loop). Publish only when every verification succeeds; interruption or verification failure does not commit. The pool is constructed per block; a persistent worker pool and resource-exhaustion limits beyond existing block bounds are future work. Multi-block application is sequential and deterministic.

### Validation and benchmarking

`dev.staticriot.riotq.v081.V081Test` runs automatically through Maven. The Java 21 local run passed 51 checks: encrypted seed/cache opening, password rejection, tampered header/ciphertext/tag rejection, checkpoint corruption and old-journal rejection, exhaustion, exclusive ledger lock, deterministic serial/parallel results, atomic invalid-block rejection, restart replay, wrong genesis, damaged/partial records, and trusted-tip rollback detection. Unanchored rollback is deliberately demonstrated as undetected. The nine Java regression suites and Python mathematical/vector checks passed. The maintainer JDK 25 benchmark workloads passed; final Maven regression output remains to be verified.

After Maven `clean` and `package`, run from the project root (PowerShell):

```powershell
java -Xms512m -Xmx512m -cp "target/classes;target/test-classes" dev.staticriot.riotq.v081.HardeningBenchmark 4 256 4
```

This produces 1,024 synthetic transactions across four blocks using distinct sender wallets, local file checkpoints, encrypted cached wallets, sequential and four-worker replicas, and a persistent ledger. Each replica must reach the same tip and expected balances; restart must replay the same ledger. A separate height-8 comparison measures five paired legacy versus encrypted cached reopening samples (one unrecorded warmup; alternating order). Reopening includes password derivation. No dedicated block warmup is used. Default report path: `target/hardening-benchmarks-4x256-w4/`. Files: `environment.txt`, `reopen.csv`, `samples.csv`, `summary.txt`. Use a fresh directory for each run; a fourth argument sets the directory. For a smaller smoke run pass `2 32 4`; for a 4,096-transaction stress run pass `16 256 4`. The last is optional, not part of Maven, and has not been run in the reference environment. Benchmark time is not network throughput. Reports must never include secrets.

### Reference multi-block benchmark (Java 21/Linux)

The 4 × 256 workload passed all 1,024 transfers. Four verification workers were configured. All serial, parallel and persistent replicas reached the same tip; reopening reproduced balances, nonces and height. Results below are one exploratory run (five paired reopening observations; four block observations), not statistically robust or a live network benchmark. An earlier run overlapped regression tests and was excluded from the reference report; this repeat did not run alongside the regression suites.

| Metric | Measured result |
| --- | ---: |
| Legacy height-8 reopening, median | 1,444.523 ms |
| Encrypted cached height-8 reopening, median | 259.971 ms |
| Reopening latency reduction | 82.0% |
| Total signing time (local checkpoint) | 14.198 s |
| Sequential in-memory block application | 2.855 s / 358.641 tx/s |
| Four-worker in-memory application | 1.171 s / 874.411 tx/s |
| Four-worker persistent application | 1.247 s / 821.196 tx/s |
| Journal size | 4,101,828 bytes |
| Ledger reopening and validated replay | 3.155 s |
| Final recipient balance | 1,024 |

Four-worker in-memory application was 2.44× as fast as the sequential total in this run. Raw data is in `research/v081-reference/`. Reopening met the preliminary 500 ms target in this environment, and the Windows results below confirm this reopening target. The signing P95 target remains unverified. Block signing times are aggregates, not per-transaction percentiles. Comparison is against the same immutable blocks, with alternating serial/parallel order, no dedicated block warmup, and a newly created worker pool per block. All timing results are machine-dependent.


### Maintainer multi-block benchmarks (Java 25/Windows 11)

All four configurations reported PASS with expected recipient balances (1,024 or 4,096) and a reported replica tip for each workload. The raw reports contain 28 block rows, 7,168 synthetic transfers across separate runs, and 20 paired reopening observations. Recalculation confirmed sequential, parallel and persistent timings and throughputs, signing totals, and both reopening medians for every run. Each run has its own synthetic chain; tips need not match between independent workloads. Raw reports do not list individual replica tips or independently establish correctness of the validator.

Environment: JDK 25.0.5.1, Windows 11, 12 available logical processors, 512 MiB maximum heap, offline mode, new worker pool per block, same-host file checkpoint, five paired reopening observations after one warmup, no dedicated block warmup.

| Blocks × transfers | Workers | Transfers | Serial tx/s | Parallel tx/s | Persistent tx/s | Parallel speedup vs paired serial |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 4 × 256 | 4 | 1,024 | 360.631 | 1,230.598 | 1,196.588 | 3.41× |
| 4 × 256 | 8 | 1,024 | 369.380 | 1,909.468 | 1,895.501 | 5.17× |
| 4 × 256 | 12 | 1,024 | 349.910 | 2,107.785 | 2,059.775 | 6.02× |
| 16 × 256 | 4 | 4,096 | 348.748 | 1,221.634 | 1,207.596 | 3.50× |

| Workload / workers | Legacy reopen P50 (ms) | Encrypted cached reopen P50 (ms) | Reduction | Signing total (s) | Ledger replay (s) | Journal bytes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 4 × 256 / 4 | 1,391.692 | 159.059 | 88.57% | 29.129 | 2.794 | 4,101,828 |
| 4 × 256 / 8 | 1,363.495 | 159.885 | 88.27% | 26.644 | 2.734 | 4,101,828 |
| 4 × 256 / 12 | 1,364.402 | 153.302 | 88.76% | 27.078 | 2.917 | 4,101,828 |
| 16 × 256 / 4 | 1,347.650 | 162.264 | 87.96% | 109.498 | 11.798 | 16,407,156 |

The cached wallet median met the preliminary 500 ms reopening target in every run. Twelve workers delivered the highest measured validation throughput, about 10.4% more than eight workers in the respective 1,024-transfer runs. Four-worker in-memory throughput decreased about 0.73% when increasing the workload to 4,096 transfers; persistent throughput increased about 0.92%. This is preliminary evidence of stable throughput over the tested block counts, not a statistical guarantee. The persistent application total was 0.74–2.84% longer than the in-memory parallel total in these runs; this difference is not an isolated measurement of disk overhead.

Average checkpoint-backed signing time was 26.02–28.45 ms per transfer; the 20 ms P95 target cannot be evaluated from block aggregates. Replay remains sequential and increases with history length. Each worker/workload configuration has only one reported run; no CPU utilization or repeated-run variance is available. These are offline validation rates, not live blockchain TPS, consensus capacity or a cryptographic security guarantee. Windows benchmark execution is verified; the final Maven regression output has not been supplied for this release.

Raw data directories:

- `research/v081-windows-jdk25-4x256-w4/`
- `research/v081-windows-jdk25-4x256-w8/`
- `research/v081-windows-jdk25-4x256-w12/`
- `research/v081-windows-jdk25-16x256-w4/`

## Security and limitations

**Never use these signatures with actual funds or live transactions.** The underlying one-time profiles remain one-time only. The v0.7 experimental wallet persists reservations and supports an independent checkpoint interface, but its legacy `wallet.bin` format stores the seed in plaintext. v0.8.1 adds an opt-in encrypted format. Local-only mode cannot detect valid-prefix rollback or copies; the checkpoint implementation must be independently durable and shared across all instances, and no such production backend is supplied. The v0.8.1 FileCheckpoint is a same-host research journal, not a trusted external service. No production key store, distributed consensus integration or side-channel hardening is provided. The v0.8 offline ledger adds experimental chain identifier binding, an address format, per-account nonce and per-wallet accepted-leaf tracking; it is not a live network and cannot prevent off-chain or cross-network key reuse. JVM memory erasure is best effort. SHA-384 message digests do not establish 128-bit overall quantum security. Most profiles still have 256-bit chain and commitment outputs; BPG384_WIDE uses 384-bit outputs, but no complete reduction exists for any profile or the wrapper.

The security goal is one-time existential unforgeability under chosen-message attack (EUF-1-CMA), extended with a precisely defined quantum adversarial model. Encoding properties and functional tests do not establish this goal. No profile has been standardized or independently audited.

Report findings with synthetic examples and public test vectors. If GitHub private vulnerability reporting is enabled, use the repository Security tab for sensitive findings; otherwise use a public issue only when disclosure is appropriate. Never include wallet secrets or credentials. No response SLA or bug bounty is promised.

## Changelog

| Milestone | Changes | Status |
| --- | --- | --- |
| v0.1 | PMCS-v1 prototype, GF(256) polynomial mirroring, SHA-256 chains, signing and verification, 2,280 checks | Implemented |
| v0.2 | Formal PMCS-v1 specification, independent Python vector implementation, 162 adversarial assertions, synthetic key-reuse finding, security policy and CI | Implemented; Java tests reproduced on Windows |
| v0.3 | Exact antichain capacity study, digest-width analysis, theoretical size/cost limits and 132 enumeration checks; no wire-format changes | Research delivered |
| v0.4 | CS384 and PG384, exact central-rank encoding, SHA-384 message digests, independent fixtures, 3,339 new checks, documented encoding bias | Research delivered; local Java 21 run recorded |
| v0.5 | Rank spreading, exact prefix-distribution analysis, BCS384/BPG384/wide profiles, 3,067 new checks, refined security model | Research delivered; local Java 21 run recorded |
| v0.6 | Reproducible benchmark harness, CSV reports, optional JCA baselines, payload model, Maven update and 234 benchmark checks | Java 21 and maintainer JDK 25 benchmark runs recorded |
| v0.7 | Merkle wallet, seed derivation, persistent reservation journal, external checkpoint interface, Python fixture, compatible buffer optimization, 129 checks | Research delivered; Java 21 validated |
| v0.7.1 | Quick and extended Merkle validation, checkpoint fixture, cross-process and forced-halt tests, wallet benchmarks | Quick and smoke locally validated; full stress passed on Windows JDK 25 |
| v0.8 | Canonical synthetic transactions and blocks, offline ledger, replay/leaf reuse rejection, benchmark | 68 local ledger checks passed; 100-transaction Linux and 100/256-transaction Windows JDK 25 workloads passed |
| v0.8.1 | Encrypted cached wallet, local checkpoint journal, persistent ledger and parallel verification | 51 local hardening checks; Java 21 1,024-transfer workload and four Windows JDK 25 runs (7,168 transfers) passed |

## Roadmap

| Version | Planned research milestone |
| --- | --- |
| v0.5 | Rank-spread encoding and security-model refinement (delivered); adversarial analysis remains ongoing |
| v0.6 | Reproducible performance and resource-use benchmarks (delivered); JDK 25 ML-DSA measurements supplied by maintainer |
| v0.7 | Finite-capacity Merkle wallet and durable reservation prototype (delivered); formal primitive security and real checkpoint backend pending |
| v0.7.1 | Merkle validation, stress testing and exploratory wallet benchmarks; full Windows run passed |
| v0.8 | Offline synthetic test-chain implemented |
| v0.8.1 | Optional encrypted wallet cache, local checkpoint and persistent parallel-validation ledger; independent checkpoint and full storage-failure testing remain open |
| v0.9 | Scientific whitepaper, prior-art assessment and independent peer review |
| v1.0 | Potential release candidate only if the security evidence justifies it |

The roadmap may change in response to cryptanalysis. Rejecting a weak candidate is a valid research outcome. No deployment date or security certification is promised. Future research releases update this README directly rather than creating new release-specific Markdown documents.

### Publishing updates (GitHub Desktop)

Extract the update into the existing repository root. Replace the root README with the consolidated version; this update extends MerkleWallet and TestChain and adds FileCheckpoint, PersistentChain, V081Test and HardeningBenchmark; existing signature and transaction formats are unchanged, and encrypted wallets have a separate on-disk format; historical documents are not automatically removed. In GitHub Desktop, review Changes (exclude `out/` and `target/`), commit to the current branch and click Push origin. Suggested summary: `RIOT-Q v0.8.1 - Encrypted wallets, persistence and parallel validation`. Build with Maven package, verify tests, then manually publish the JAR on GitHub Releases as a pre-release. No automated publishing, tagging or release creation is configured. The updated existing CI workflow runs tests only. No Git CLI is required. After a successful Maven package, generate the checksum manually in PowerShell from the repository root:

```powershell
$file = "target\riot-q-research-0.8.1-alpha.jar"
$hash = (Get-FileHash $file -Algorithm SHA256).Hash.ToLower()
"$hash  riot-q-research-0.8.1-alpha.jar" | Set-Content target\SHA256SUMS.txt -Encoding ASCII
```

Attach the JAR and checksum to a manual pre-release tagged `v0.8.1-alpha`; a checksum is integrity verification, not publisher authentication. Do not publish wallet state or compiled output in the source repository. GitHub's Security tab uses a short `SECURITY.md` pointing to the README. No separate release documentation is added. The README is the central release documentation.

## Contributing and license

Contributions are welcome in mathematical analysis, implementation correctness, independent test vectors, reproducible benchmarking, security modeling and prior-art review. Clearly distinguish hypotheses, measured results, mathematical lemmas and proven cryptographic guarantees. Include regression tests and update this README for any change to a profile or wire format. Keep build artifacts such as `out/` and `target/` out of commits.

RIOT-Q is distributed under the MIT license. See [LICENSE](LICENSE). No certification, fitness for a particular purpose or warranty is implied.

Project: **RIOT-Q / Static Riot** — https://staticriot.dev/

## References

These sources provide context and prior art, not endorsement of RIOT-Q.

- [Revisiting the Constant-sum Winternitz One-time Signature with Applications to SPHINCS+ and XMSS](https://eprint.iacr.org/2023/850).
- [NIST SP 800-208 — Recommendation for Stateful Hash-Based Signature Schemes](https://csrc.nist.gov/pubs/sp/800/208/final).
- [RFC 8391 — XMSS](https://www.rfc-editor.org/rfc/rfc8391).
- [RFC 10033 — Hash-Based Signatures: State and Backup Management](https://www.rfc-editor.org/info/rfc10033/).
- [NIST FIPS 204 — Module-Lattice-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/204/final).
- [Java 25 Security Standard Algorithm Names](https://docs.oracle.com/en/java/javase/25/docs/specs/security/standard-names.html).
- [NIST FIPS 205 — Stateless Hash-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/205/final).
- [Brassard, Høyer and Tapp — Quantum Algorithm for the Collision Problem](https://arxiv.org/abs/quant-ph/9705002).
- [DAG signature research](https://crypto.ethz.ch/publications/BleMau94.html).
- [Bitcoin BIP-360 proposal](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki).

