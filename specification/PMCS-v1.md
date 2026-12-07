# RIOT-Q PMCS-v1 — experimental specification

Status: research draft, repository milestone v0.2. Wire format unchanged from v0.1. No security level assigned. Never use to protect real assets.

## Notation and parameters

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

## Encoding

Interpret bytes of `d = H_1(s,m)` as coefficients a_0 through a_31 of P(X) = sum(a_j X^j) in increasing degree order. In the field, addition is XOR and multiplication is carryless multiplication reduced modulo x^8+x^4+x^3+x^2+1. Evaluate P at each field byte x=1..40 in that order. Interpret each resulting field byte y as an integer in [0,255]. Set p[2(x-1)] = y and p[2(x-1)+1] = 255-y, where subtraction is ordinary integer arithmetic, not field arithmetic.

## Algorithms

KeyGen: independently sample s and 80 secrets v[i,0] uniformly from 32-byte strings using a cryptographically secure random generator. For i=0..79 and j=0..254 compute v[i,j+1] = H_2(s,u8(i)||u8(j)||v[i,j]). Define pk = s || H_3(s,v[0,255]||...||v[79,255]). Private state consists of the salt, secrets and a single-use state flag. No private-key serialization format is defined. The signer may compute intermediate chain values on demand.

Sign(sk,m): reject null input and an already-consumed key. Irreversibly consume the key before releasing any signature. Compute p by encoding the message with the public salt. Return sigma = v[0,p[0]]||...||v[79,p[79]]. Destroy the secrets as far as the execution environment permits. The current Java guard is only in-process; no durable state is implemented.

Verify(pk,m,sigma): reject null arguments and lengths other than 64 and 2560 for pk and sigma respectively. Parse s from the first 32 bytes of pk, and C from the last 32. Compute p. For each i, parse the corresponding 32-byte signature block, then apply transitions j=p[i] through 254 inclusive (none if p[i]=255). Concatenate the resulting endpoints in chain order; accept iff H_3(s,endpoints)=C. Java uses MessageDigest.isEqual for the final comparison. Caller must provide stable input arrays during calls. This does not constitute a side-channel audit.

## Correctness and cost

Each honest signature block is a chain prefix endpoint; verification completes that chain. The mirror pair sums to 255, so signing and verifying each execute exactly 40*255 = 10200 chain hashes; key generation executes 20400. Sign and verify each also compute one message digest; verify and KeyGen each compute one endpoint commitment. These are hash invocations, not SHA-256 compression-block counts or runtime measurements.

For distinct digests, the difference polynomial is nonzero of degree at most 31 and has at most 31 roots. At least nine evaluation points differ. Each differing mirror pair contributes one decrease and one increase, so at least nine coordinates decrease and nine increase. This bound is tight: the degree-31 polynomial product of (X-x) for x=1..31 differs from the zero polynomial at exactly nine evaluation points. The constant sum alone prevents a distinct codeword from being reachable solely by advancing every coordinate. These are encoding properties only, not unforgeability proofs.

## Interoperability

`src/test/resources/riotq/pmcs-v1.properties` contains full public deterministic fixtures in lower-case hex, and decimal chain positions. The Python reference uses explicit polynomial powers and carryless multiplication/long division independently of the Java arithmetic. Its public deterministic test secrets must never be treated as a wallet key derivation method. `AdversarialTest` verifies the fixture in Java. Java signing is randomized-key functional tested by SelfTest, not deterministic signing KAT tested.

## Security scope

See `research/CRYPTANALYSIS-v0.2.md`. No claimed EUF-CMA proof, post-quantum security level, resistance to side channels, durable key state, wallet protocol, replay protection, address format, standardization or suitability for blockchain consensus. Do not sign real transactions.
