# Security policy

RIOT-Q is experimental and unaudited. No security level has been established. Never use any version to protect real funds, authorize live cryptocurrency transactions or secure production systems. The six underlying profiles remain strictly one-time signatures. The v0.7 Merkle wallet is a finite-capacity research prototype, not a production wallet; local-only state cannot prevent complete rollback or cloned-key reuse. The checkpoint interface has no production backend. v0.8 is an offline, in-memory synthetic ledger, not a live cryptocurrency or secure wallet. Ledger replay checks cannot prevent off-chain, cross-chain or fork-related key reuse.

The canonical specification, limitations and reporting policy are in [README.md](README.md#security-and-limitations). Use synthetic data when reporting findings; never share real secrets or credentials. This short file exists for GitHub's Security tab only.
