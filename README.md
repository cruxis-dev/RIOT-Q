# RIOT-Q research prototype 0.1

**Experimental, unaudited, one-time signature candidate. Never use for real funds or production.**

Independent Java implementation of a candidate combining polynomial evaluation over GF(256) with mirrored hash chains. The underlying ingredients are established; novelty of the combination has not been established. This is not a standardized algorithm, nor a security proof or claim of 128-bit quantum security.

## Run (Java 21+)

Linux/macOS:
```
mkdir -p out
javac -d out src/main/java/dev/staticriot/riotq/RiotQ.java src/test/java/dev/staticriot/riotq/SelfTest.java
java -cp out dev.staticriot.riotq.SelfTest
```
Windows PowerShell: use the same commands (replace `mkdir -p out` with `New-Item -ItemType Directory -Force out`). IntelliJ: open folder, mark src/main/java and src/test/java as source roots, run SelfTest.main.

## Candidate specification

All hashes SHA-256; domain prefix hex 52510001. Public salt 32 random bytes, 80 independent random 32-byte secrets. Hash function H(tag,salt,data) = SHA-256(prefix || tag byte || salt || data). Message digest uses tag 1. Interpret digest bytes in increasing polynomial coefficient order over GF(256) with modulus 0x11d. Evaluate at field elements 1..40. For each y, output positions y and 255-y. Chain i, step j uses tag 2 and data byte(i)||byte(j)||previous 32 bytes. Endpoints are reached after 255 steps. Public key = salt || H(3,salt, concatenated endpoints in order). Signature = ordered concatenation of chain values at encoded positions. Verify by computing remaining chain steps and comparing the endpoint commitment. Fixed signature 2560 bytes; public key 64 bytes; 10200 chain hashes each for sign and verify; 20400 for key generation. Other hashes excluded.

A nonzero polynomial of degree at most 31 has at most 31 roots, so distinct digests differ at at least 9 evaluation points. Mirroring means at least 9 chain positions must go backwards and at least 9 forwards for any distinct digest. This is a combinatorial property, not a proof of signature unforgeability or additive security. The prototype does not handle collisions, quantum reductions, side channels, persistent state, concurrency across processes, wallet backup, blockchain serialization or key migration. One-time keys must never sign two different messages, including unconfirmed transactions and replacement transactions. A synchronized in-memory guard is only a demo and cannot secure backup/restore. Java memory clearing is best effort. SHA-256 is not a claim of 128-bit quantum collision resistance. No performance or size superiority is claimed.

## Prior art to investigate
- Winternitz, constant-sum WOTS and WOTS+C: https://eprint.iacr.org/2023/850
- DAG signature theory: https://crypto.ethz.ch/publications/BleMau94.html
- Hash-based signature literature: https://doi.org/10.1186/s42400-022-00117-w
- Bitcoin migration proposal: https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki

## Research next steps
Review related literature on error-correcting-code encodings, formalize one-time EUF-CMA in the quantum random oracle model, model multi-signature leakage, benchmark against standardized signatures and optimize only after analysis. Do not deploy on mainnet.
