# RIOT-Q v0.4 research update

Merge these new files into your existing repository root (the folder containing pom.xml). This is an additive update; it does not change PMCS-v1, the existing README, pom.xml, LICENSE or workflows. Review files in GitHub Desktop before committing. Existing v0.2/v0.3 files are required for the full historical test run. Project Maven version is unchanged; v0.4 refers to this research update.

From PowerShell in the repository root, with Java 21+ available:

```powershell
New-Item -ItemType Directory -Force out | Out-Null
$sources = Get-ChildItem src/main/java,src/test/java -Recurse -Filter *.java | ForEach-Object { $_.FullName }
javac -d out $sources
java -cp "out;src/test/resources" dev.staticriot.riotq.SelfTest
java -cp "out;src/test/resources" dev.staticriot.riotq.AdversarialTest
java -cp "out;src/test/resources" dev.staticriot.riotq.v04.V04Test
py -3 tools/v04_vectors.py --check
```

Expected: 2280 original checks, 162 adversarial assertions, 3339 v0.4 checks, independent vectors reproduced. Python is optional for the Java tests; vectors are included. Run commands from the root as tests read resources by relative path. The included v0.4 workflow is configured for Java 21/25 and Python 3.12; only Java 21 and local Python were actually run by the update author.

GitHub Desktop: select RIOT-Q, review Changes (exclude out/ and target/), commit with summary `RIOT-Q v0.4 - Constant-sum and polynomial-grouped research profiles`, then Push origin. Do not publish production/security claims. All new code is intended under the repository's existing MIT license.

Read specification/RIOT-Q-v0.4.md and research/CRYPTANALYSIS-v0.4.md before using the public research API. One-time synthetic testing only. No real funds or live transactions.
