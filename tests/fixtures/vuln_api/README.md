# vuln-api fixtures

Committed JSON bodies matching the authoritative server serialization
(vuln-api repo: `cve_worker/src/worker.js`). Deserialization tests live in
`src/vuln_api/mod.rs`; full-HTTP-path contract tests in
`tests/vuln_api_contract.rs`.

| Fixture | Verdict |
|---|---|
| `check_clean.json` | known package, no advisories |
| `check_vulnerable.json` | one advisory with `fixed_version` remediation |
| `check_malware.json` | `MAL-*` advisory, no version range, no fix, `malware: true` wire flag |
| `check_unknown.json` | unknown package — `/check` answers 200 clean, not 404 |
| `package_profile.json` | `/v1/packages/:eco/:name` profile — full server serialization (all 14 `formatAdvisorySummary` fields + full `package` block), two advisories (GHSA + `MAL-*`) |
| `package_profile_not_found.json` | profile route 404 body — `{"error":"Package not found"}` |

The profile fixtures track `packageProfileHandler` (vuln-api repo:
`cve_worker/src/worker.js`, ~lines 484-541); the CLI deserializes a tolerant
subset and ignores the extra fields.

## Deterministic staging targets

The staging worker (`https://cve-worker-staging.corgea.workers.dev`) serves
stable verdicts for these targets; the `#[ignore]`d tests in
`tests/vuln_api_contract.rs` assert them:

| Target | Ecosystem | Verdict |
|---|---|---|
| `axios@0.21.0` | npm | vulnerable (CVE-2021-3749, fixed in 0.21.2) |
| `minimist@0.0.8` | npm | vulnerable |
| `node-fetch@2.6.0` | npm | vulnerable |
| `mezzanine==6.0.0` | pypi | vulnerable (CVE-2025-29573) |
| `jupyter_server==2.14.0` | pypi | vulnerable (the client sends `jupyter-server`) |

Run the staging contract tests with:

```sh
cargo test --test vuln_api_contract -- --ignored
```
