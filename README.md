# Q-Ready: post-quantum crypto readiness scanner

[![Q-Ready crypto scan](https://github.com/MadhuKoppu/qready-scanner/actions/workflows/qready-scan.yml/badge.svg)](https://github.com/MadhuKoppu/qready-scanner/actions/workflows/qready-scan.yml)
[![Pages](https://github.com/MadhuKoppu/qready-scanner/actions/workflows/pages.yml/badge.svg)](https://MadhuKoppu.github.io/qready-scanner/)

**Live demo:** https://MadhuKoppu.github.io/qready-scanner/

Q-Ready finds the cryptography in your code that needs replacing: algorithms that are **broken today** (MD5, SHA-1, DES, RC4, TLS 1.0/1.1, RSA-1024) and algorithms that are **quantum-vulnerable** (RSA, ECDSA, ECDH, X25519, Ed25519, DSA, Diffie-Hellman). It scores your readiness, writes a **Cryptographic Bill of Materials (CBOM)**, and runs on every commit as a GitHub Action that blocks new critical crypto.

It has **zero dependencies**: no `npm install`, no Python packages, no OpenSSL. The same ~400-line scanner core runs in Node.js on GitHub's runners and in the browser on GitHub Pages.

## Why

On 2 December 2026 the Office of the National Cyber Director, NSA and CISA issued a [joint statement](https://www.whitehouse.gov/briefings-statements/2026/12/joint-statement-on-recent-advances-in-cryptographic-and-cybersecurity-capabilities/) that frontier AI models have made discoveries affecting the security of *some* cryptography in use. Their assessment is that this is **not an immediate, widespread threat**. They still call on industry and government to "expeditiously upgrade" digital infrastructure, building on Executive Order 14412 and its push to post-quantum cryptography.

You cannot upgrade cryptography you cannot find. Most teams have no inventory. Q-Ready builds one automatically and keeps it current.

> The statement does not name which algorithms are affected. Q-Ready does not claim any specific algorithm was broken by AI. It flags what is publicly known to be quantum-vulnerable (Shor's and Grover's algorithms) or classically broken, and maps each finding to the NIST post-quantum standards: FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA).

## How it works

```
                 ┌──────────────────────────────────┐
                 │  scanner/core.js                 │
                 │  18 rules · X.509 DER parser     │   one file, plain JS,
                 │  scoring · roadmap · CBOM/SARIF  │   no dependencies
                 └───────────────┬──────────────────┘
               ┌─────────────────┴─────────────────┐
               ▼                                   ▼
   scanner/cli.js  (Node built-ins)        web/index.html  (browser)
   GitHub Action on every push / PR        GitHub Pages, drag & drop
   · job summary table                     · nothing is uploaded
   · inline PR annotations                 · CBOM / SARIF export
   · SARIF → code scanning                 · Mosca timeline
   · fails build on critical findings
```

1. **Detect.** Each line is matched against rules for key exchange, public-key crypto, signatures, hashes, ciphers, protocols, key sizes, committed private keys and insecure randomness. Word boundaries are tuned so `X25519MLKEM768` isn't reported as X25519 and `ML-DSA` isn't reported as DSA.
2. **Parse certificates.** `.pem` / `.crt` content is decoded from DER directly to read the key type and size, the signature algorithm and the expiry date.
3. **Score.** Findings are weighted by risk (critical 10, high 5, medium 2, low 1), with diminishing returns for repeats, into a 0-100 score and an A-F grade.
4. **Plan.** Findings are sorted into a four-phase roadmap:
   1. Fix what is broken today.
   2. Stop "harvest now, decrypt later" by moving key exchange to hybrid ML-KEM.
   3. Move public keys, signatures and PKI to ML-DSA.
   4. Harden symmetric crypto and build crypto-agility.
5. **Report.** `cbom.json` (CycloneDX 1.6), `qready.sarif`, `report.json`, and a Markdown summary.

| Risk | Examples | Recommended replacement |
|---|---|---|
| Critical | DH / ECDH / X25519 key exchange, MD5, DES/3DES, RC4, TLS 1.0/1.1, RSA < 2048, committed private keys | Hybrid X25519 + ML-KEM-768; SHA-256+; AES-256-GCM; TLS 1.3 |
| High | RSA, ECDSA, EdDSA, DSA, SHA-1, ECB mode, quantum-vulnerable certificates | ML-DSA-65 / ML-KEM-768; SHA-256+; GCM |
| Medium | `Math.random` / `random.choice` used for tokens and keys; expired certificates | CSPRNG; renew |
| Low | AES-128 (Grover's algorithm) | AES-256 |
| PQC-ready | ML-KEM, ML-DSA, SLH-DSA, X25519MLKEM768 | Counted as progress |

## Use it in your repository

```yaml
# .github/workflows/crypto.yml
name: Crypto scan
on: [push, pull_request]
jobs:
  qready:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: MadhuKoppu/qready-scanner@v1
        id: qready
        with:
          path: .
          fail-on: critical        # critical | high | medium | low | none
      - run: echo "Score ${{ steps.qready.outputs.score }}/100"
```

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | Directory to scan |
| `fail-on` | `critical` | Fail the job at or above this risk |
| `output-dir` | `qready-out` | Where reports are written |
| `ignore-file` | `.qreadyignore` | gitignore-style skip list, or `none` |
| `max-annotations` | `25` | Inline PR annotations |

Outputs: `score`, `grade`, `critical`, `total`. To suppress a reviewed line, add the comment `qready-ignore` to it.

## Run it locally

```bash
node scanner/cli.js --path samples/vulnerable-app --ignore-file none --fail-on none
node --test tests/*.test.js
node scripts/build-site.js     # then open _site/index.html
```

## Repository layout

```
action.yml                      reusable composite GitHub Action
scanner/core.js                 rules, certificate parser, scoring, CBOM, SARIF
scanner/cli.js                  Node runner: file walk, reports, Actions output
web/index.html                  browser UI (built into _site/ for Pages)
scripts/build-site.js           builds the Pages site
samples/vulnerable-app/         intentionally vulnerable demo code
tests/core.test.js              node:test unit tests
.github/workflows/              scan + Pages deployment
```

## Limits

Q-Ready uses pattern matching, not full program analysis. It finds likely uses of an algorithm, which can include comments or code that never runs, and it cannot see crypto inside compiled dependencies. Treat it as an inventory and early-warning tool, and review each finding.

## License

MIT
