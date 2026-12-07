# Installing RIOT-Q v0.2 research update

This is an additive overlay for the original v0.1 project, not a new standalone project. Extract the contents into the repository root (the folder containing pom.xml). It does not replace README.md, pom.xml, LICENSE or the original Java implementation. The software/wire format remain v0.1; v0.2 is a research milestone. Review any filename conflicts before copying. The GitHub workflow invokes the plain Java tests directly; `mvn test` alone does not run these main-method tests.

## Run on Windows PowerShell (Java 21+)

```powershell
New-Item -ItemType Directory -Force out | Out-Null
$sources = Get-ChildItem src/main/java,src/test/java -Recurse -Filter *.java | ForEach-Object { $_.FullName }
javac -d out $sources
if ($LASTEXITCODE -ne 0) { throw 'Compilation failed' }
java -cp out dev.staticriot.riotq.SelfTest
java -cp out dev.staticriot.riotq.AdversarialTest
```

Optional independent fixture check (Python 3): `python tools/reference_vectors.py --check`.

Linux/macOS: `mkdir -p out && javac -d out $(find src/main/java src/test/java -name '*.java') && java -cp out dev.staticriot.riotq.SelfTest && java -cp out dev.staticriot.riotq.AdversarialTest`.

## Suggested README addition

### v0.2 research milestone

- [PMCS-v1 specification](specification/PMCS-v1.md)
- [Initial cryptanalysis and limitations](research/CRYPTANALYSIS-v0.2.md)
- [Reproducible test results](research/TEST-RESULTS-v0.2.txt)
- [Running the tests](UPDATE-v0.2.md)

RIOT-Q remains an experimental one-time signature construction. Do not use for real funds. The v0.2 tests demonstrate failure under deliberate key reuse; no security level or novelty claim has been established.

Ignore local build artifacts (`out/`, `target/`, `*.class`, `__pycache__/`) in your existing .gitignore before committing.
