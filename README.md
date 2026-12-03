# Q-Ready: find the cryptography you have to replace

[![Q-Ready crypto scan](https://github.com/MadhuKoppu/qready-scanner/actions/workflows/qready-scan.yml/badge.svg)](https://github.com/MadhuKoppu/qready-scanner/actions/workflows/qready-scan.yml)
[![Pages](https://github.com/MadhuKoppu/qready-scanner/actions/workflows/pages.yml/badge.svg)](https://MadhuKoppu.github.io/qready-scanner/)

On 2 December 2026, the White House Office of the National Cyber Director (ONCD), NSA and CISA said frontier AI models have made discoveries that affect *some* cryptography in use, and pushed for a faster move to post-quantum cryptography. The first step in any migration is an inventory, and most teams don't have one.

**Q-Ready gives you that inventory in seconds.** Point it at a repository, a config or a certificate, and it lists every algorithm that is **broken today** or **quantum-vulnerable**, gives each file and line, and recommends the NIST post-quantum replacement.

### [▶ Try it in your browser](https://MadhuKoppu.github.io/qready-scanner/) · nothing is uploaded

Or from a terminal, with nothing to install (Node.js 18+):

```bash
git clone https://github.com/MadhuKoppu/qready-scanner && cd qready-scanner
node scanner/cli.js --path /path/to/your/repo --fail-on none
```

## What you get

This is real output from the intentionally vulnerable [sample app](samples/vulnerable-app/) in this repository (7 files, 138 lines):

```
Q-Ready 1.0.0  score 4/100 (grade F)
7 files scanned, 0 skipped (binary/large). critical 15, high 17, medium 2, low 1, pqc-ready 4
  critical samples/vulnerable-app/auth.py:9             MD5
  critical samples/vulnerable-app/auth.py:18            Undersized RSA / DH / DSA key
  critical samples/vulnerable-app/config/nginx.conf:6   Legacy SSL / TLS 1.0-1.1
  critical samples/vulnerable-app/config/nginx.conf:7   Classical elliptic-curve key exchange
  ...
```

- **A findings list:** 35 findings across 6 files. 12 can be broken today and 23 are quantum-vulnerable. It also finds the 4 places that already use post-quantum crypto (ML-KEM / ML-DSA).
- **A migration roadmap** in four phases, ordered by urgency: fix what is broken today (12), stop harvest-now-decrypt-later (9), move signatures and PKI (13), then harden symmetric crypto (1).
- **Certificate analysis.** `.pem` / `.crt` files are decoded from raw DER, without OpenSSL, to read the key type and size, the signature algorithm and the expiry date.
- **Standard reports:** a CycloneDX 1.6 **CBOM** (Cryptographic Bill of Materials), **SARIF** for GitHub code scanning, JSON and Markdown.
- **A CI gate.** As a GitHub Action, it annotates pull requests inline and fails the build when new critical crypto is added.
- **Zero dependencies:** no `npm install`, no Python packages, no OpenSSL. The same ~400-line core runs in Node.js and in the browser.

## Why this matters now

These are the dates that drive the deadline. Each is linked to its source.

| Date | What happened |
|---|---|
| 22 Jun 2026 | [Executive Order 14412](https://www.executive-orders.com/eos/14412), *Securing the Nation Against Advanced Cryptographic Attacks*, requires federal high-value and high-impact systems to use PQC key establishment by **31 Dec 2030** and PQC signatures by **31 Dec 2031**. |
| Aug 2026 | [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) standardizes the hybrid TLS 1.3 groups `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`. |
| 27 Oct 2026 | NIST finalizes [IR 8547](https://www.helpnetsecurity.com/2026/10/28/nist-post-quantum-cryptography-migration-roadmap/): quantum-vulnerable public-key algorithms (RSA, ECDSA, EdDSA, ECDH, DH), **regardless of key size**, are deprecated after 2030 and disallowed after 2035. AES-128/192/256 all stay approved. |
| 2 Dec 2026 | ONCD, NSA and CISA issue a [joint statement](https://www.whitehouse.gov/briefings-statements/2026/12/joint-statement-on-recent-advances-in-cryptographic-and-cybersecurity-capabilities/): AI discoveries affect some cryptography. Their current assessment is that this is **not an immediate, widespread threat**. NSA separately told national security system owners to [accelerate the PQC transition](https://www.cybersecuritydive.com/news/ai-encryption-quantum-nsa-cisa-oncd-cryptography-warnings/876273/). |

**What Q-Ready does not claim.** The statement does not say which algorithms are affected, and nothing public says RSA or ECC has been broken. Q-Ready flags what is *publicly known* to be quantum-vulnerable (by Shor's algorithm) or classically broken. It maps each finding to the NIST standards [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) (ML-KEM), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) (ML-DSA) and [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) (SLH-DSA). You don't have to decide how worried to be: the IR 8547 deadlines apply either way.

## What it detects

| Risk | Examples | Recommended replacement |
|---|---|---|
| Critical | DH / ECDH / X25519 key exchange (harvest now, decrypt later), MD5, DES / 3DES, RC4, SSL / TLS 1.0-1.1, RSA / DH / DSA under 2048 bits, committed private keys | Hybrid X25519 + ML-KEM-768; SHA-256+; AES-256-GCM; TLS 1.3 |
| High | RSA, ECDSA, EdDSA, DSA, SHA-1, ECB mode, quantum-vulnerable certificates | ML-DSA-65 / ML-KEM-768; SHA-256+; GCM |
| Medium | `Math.random` / `random.choice` used for tokens and keys; expired certificates | A CSPRNG; renew |
| Low | AES-128: still NIST-approved, but CNSA 2.0 requires AES-256 | AES-256 where CNSA 2.0 or decades-long secrecy applies |
| PQC-ready | ML-KEM, ML-DSA, SLH-DSA, `X25519MLKEM768` | Counted as progress |

It has 18 pattern rules plus 3 certificate checks, and it covers source code, configs (nginx, sshd, Terraform, cloud key specs) and certificates in any text format. Word boundaries are tuned so `X25519MLKEM768` is not reported as X25519 and `ML-DSA` is not reported as DSA.

## What it cannot do

Q-Ready is an **inventory and early-warning tool**. It is not a proof of security, and it is not a substitute for a crypto review. It matches patterns line by line and does not analyze how the program runs. In practice:

| It will... | Example |
|---|---|
| Flag mentions in comments and docs | `// we removed MD5 last year` → MD5 finding |
| Miss crypto chosen by library defaults | `ssl.create_default_context()`, or Java `Cipher.getInstance("AES")` (which defaults to ECB) |
| Miss key sizes held in variables | `rsa.generate(bits)` is reported as RSA, but not as *undersized* |
| Not see compiled code | Crypto inside JARs, binaries, vendored libraries or a live server's TLS config |

Suppress a reviewed line by adding the comment `qready-ignore` to it, or skip paths with `.qreadyignore`. For live endpoints, pair Q-Ready with a TLS scanner. For dependencies, pair it with an SBOM tool.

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

Outputs: `score`, `grade`, `critical`, `total`.

Tip: on an existing codebase, start with `fail-on: none` to get the inventory, then switch to `critical` so no *new* broken crypto gets in.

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

1. **Detect.** Each line is matched against rules for key exchange, public-key crypto, signatures, hashes, ciphers, protocols, key sizes, committed private keys and insecure randomness.
2. **Parse certificates.** Key type and size, signature algorithm and expiry are read from the DER bytes, including ML-DSA and SLH-DSA certificate OIDs.
3. **Score.** Findings are weighted by risk (critical 10, high 5, medium 2, low 1), with diminishing returns for repeats, into a 0-100 score and an A-F grade. The score is a way to track progress over time. It is not a compliance measure.
4. **Plan.** Findings are sorted into the four-phase roadmap.
5. **Report.** It writes `cbom.json` (CycloneDX 1.6), `qready.sarif`, `report.json` and a Markdown summary.

The web demo also includes a calculator for Mosca's inequality. If data must stay secret for *X* years and migration takes *Y* years, you are exposed when *X + Y* exceeds *Z*, the years until a cryptographically relevant attack. *Z* is your own assumption, because no agency has published one.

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

## Contributing

False positives, missed patterns and new language idioms are the most useful reports. Please open an issue with the line that was misclassified. Each rule is a single regular expression in [scanner/core.js](scanner/core.js) with a test in [tests/core.test.js](tests/core.test.js).

## License

MIT
