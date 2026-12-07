# Initial cryptanalysis — v0.2

## Research question

Can polynomial mirroring deliver a measurable advantage over established constant-sum Winternitz encodings, without worsening security, signature size or cost? Open question. No novelty or superiority established.

## 1. One-time signing security goal

In a one-time existential unforgeability under chosen-message attack (EUF-1-CMA) experiment, the adversary receives the public key, requests at most one classical signature for a message of its choosing, and wins if it outputs a verifying signature for a different message. A quantum version must specify oracle access and adversarial resources, including queries, memory and time. No reduction is provided here. Strong unforgeability (new signature even for the previously signed message) is a separate question.

The directed-distance argument only excludes pure forward-chain advancement from a single honest signature when the two digests differ. It does not exclude digest collisions, alternate chain preimages, endpoint-commitment second preimages, or interactions among these events. Multiple decreasing coordinates do not imply additive security bits.

## 2. Concrete limitation: deliberate reuse

After multiple signatures with a fixed key, the earliest disclosed value in each chain can be advanced independently. A new encoded digest is reachable by forward steps whenever every coordinate is at least the corresponding minimum across the disclosed signatures. For mirrored pairs this means the new evaluation lies in the inclusive interval spanned by the disclosed evaluations at that point. The reference reproduces this behavior only against public synthetic keys and messages.

Observed deterministic experiment: 16 exposed signatures, 22 target candidates until a new message's reachable signature was constructed. The independent Python verifier and existing Java verifier both accept it. This is a demonstration of failure under prohibited reuse, not a break of the intended one-time security model. These fixed inputs are not a statistical estimate, and 16 is not a safe reuse threshold. Even two signatures violate the assumption. The production-facing Java signer rejects a second signing call on the same live object; that guard is not durable wallet state.

## 3. Generic quantum collision ceiling

For an ideal 256-bit message hash, generic quantum collision algorithms can have query complexity on the order of 2^(256/3), about 2^85.3, under suitable ideal-oracle and resource assumptions. Since the salt is public before the adversary chooses its signing query, a digest collision allows a signature for one message to verify for another. This is a generic query-model attack path, not a concrete estimate of practical quantum hardware costs. A 128-bit quantum collision-security target cannot be justified by the existing digest width alone. A wider message digest would require a new encoding and parameter analysis, and would not by itself establish the target.

## 4. Implementation and operational limitations

- SHA-256 is supplied by the Java cryptography provider; the composition and arithmetic are custom. No cryptographic library is embedded.
- No persistence, anti-rollback mechanism, backup policy, crash-consistent key allocation, or signing-state transfer. Never reuse a key after restoring any state.
- Java memory erasure is best effort; runtime allocations and provider internals are not audited. Mutable input arrays must remain stable during operations.
- Fixed-size input rejection is implemented, but no network or transaction parser is specified. No denial-of-service benchmark or side-channel evaluation.
- Public key commitment and message hash have different security roles; analyze them separately. No independent audit or formal proof.

## 5. Next gates

1. Specify an adversarial model and derive explicit security bounds (or reject the candidate).
2. Compare directed-distance properties to Bos-Chaum constant-sum encodings, WOTS+ and WOTS+C. Investigate prior art on Reed-Solomon-like evaluation encodings and antichains.
3. Evaluate digest-width changes and alternative encodings with honest byte/cost accounting. Do not truncate chain outputs merely to hit the signature-size target.
4. Only after a justified primitive, investigate many-time signing and durable state. Standard hash-based signatures already use Merkle trees; a tree wrapper alone is not a novel construction.

## Reading

- NIST SP 800-208: https://csrc.nist.gov/pubs/sp/800/208/final
- RFC 8391 (XMSS): https://www.rfc-editor.org/rfc/rfc8391
- RFC 10033 (state and backup management): https://www.rfc-editor.org/rfc/rfc10033
- Improving Hash-Based Signature Schemes: From Theory to Practice: https://doi.org/10.1007/978-981-96-1218-5_21
- SPHINCS-alpha: https://opencryptology.org/2022/059
- Brassard, Høyer and Tapp, Quantum Algorithm for the Collision Problem: https://arxiv.org/abs/quant-ph/9705002
