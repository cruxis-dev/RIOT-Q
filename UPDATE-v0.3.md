# RIOT-Q v0.3 research update

Extract into the existing repository root. This additive update contains a mathematical analysis, a reproducible parameter study (Python 3 standard library only) and its recorded output. No Java files, test vectors, CI configuration, README or existing security notices are replaced.

Run from the root:

    python tools/parameter_study.py

On Windows, `py -3 tools/parameter_study.py` is an alternative if the Python launcher is installed. Expected: 132 exact enumeration checks passed, followed by parameter table and parameter assertions passed. The analysis is not a security proof. Keep existing Java tests and all research-only warnings.
