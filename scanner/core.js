/*! Q-Ready scanner core | zero dependencies | MIT License
 *  Finds quantum-vulnerable and classically broken cryptography in source code,
 *  configs and X.509 certificates. Runs unchanged in Node.js and in the browser.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.QReady = factory();
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const VERSION = '1.0.0';
  const RISKS = ['critical', 'high', 'medium', 'low', 'safe'];
  const WEIGHT = { critical: 10, high: 5, medium: 2, low: 1, safe: 0 };
  const SEVERITY = { critical: '9.5', high: '7.5', medium: '5.0', low: '3.0' };

  const FIX = {
    kem: 'Hybrid key exchange X25519 + ML-KEM-768 (FIPS 203), then pure ML-KEM',
    sig: 'ML-DSA-65 (FIPS 204); SLH-DSA (FIPS 205) for long-lived roots',
    pke: 'ML-KEM-768 for key transport, ML-DSA-65 for signatures',
    hash: 'SHA-256 or stronger (SHA-384, SHA3-256)',
    sym: 'AES-256-GCM or ChaCha20-Poly1305',
    tls: 'TLS 1.3 only, with the hybrid X25519MLKEM768 group',
  };
  // NIST IR 8547 (final, Oct 2026) applies to all quantum-vulnerable public-key algorithms regardless of key size.
  const IR8547 = ' NIST IR 8547 deprecates it after 2030 and disallows it after 2035.';

  // Word boundary that treats "_", "-", "." and "/" as separators (unlike \b).
  const B = (s) => new RegExp('(?<![a-z0-9])(?:' + s + ')(?![a-z0-9])', 'i');
  // Built in two parts so this file never contains a literal key header.
  const PK_HEADER = new RegExp('-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIV' + 'ATE KEY-----');

  const RULES = [
    { id: 'QR001', name: 'Finite-field Diffie-Hellman', cat: 'key-exchange', risk: 'critical', threat: 'quantum', primitive: 'key-agree',
      re: B('diffie[-_ ]?hellman|createDiffieHellman|getDiffieHellman|DHParameterSpec|dhparams?|ffdhe\\d{4}|DHE?[-_](?:RSA|DSS)'),
      why: "Broken by Shor's algorithm. Traffic recorded today can be decrypted later (harvest now, decrypt later)." + IR8547, fix: FIX.kem },
    { id: 'QR002', name: 'Classical elliptic-curve key exchange', cat: 'key-exchange', risk: 'critical', threat: 'quantum', primitive: 'key-agree',
      re: B('ECDHE?(?!\\.)|createECDH|X448|curve25519|X25519(?![-_]?(?:MLKEM|Kyber))'),
      why: 'ECDH and X25519 alone fall to a quantum computer; recorded sessions are at risk (harvest now, decrypt later).' + IR8547, fix: FIX.kem },
    { id: 'QR003', name: 'RSA', cat: 'public-key', risk: 'high', threat: 'quantum', primitive: 'pke',
      re: B('RSA|ssh-rsa|RS(?:256|384|512)|PS(?:256|384|512)|RSA[-_]?(?:OAEP|PSS)|RSAES[-_]\\w+|RSASSA[-_]\\w+|PKCS1|(?:sha\\d*|md5)WithRSA(?:Encryption)?|rsaEncryption'),
      why: "RSA of any size is broken by Shor's algorithm on a large quantum computer." + IR8547, fix: FIX.pke },
    { id: 'QR004', name: 'ECDSA / elliptic-curve signatures', cat: 'signature', risk: 'high', threat: 'quantum', primitive: 'signature',
      re: B('ECDSA|secp256[rk]1|secp384r1|secp521r1|prime256v1|nistp(?:256|384|521)|ecdsa-sha2-nistp\\d+|ES256K?|ES384|ES512|P-(?:256|384|521)|ec\\.generate_private_key|ecPublicKey|SHA\\d+withECDSA'),
      why: "Elliptic-curve discrete log is broken by Shor's algorithm; signatures can be forged." + IR8547, fix: FIX.sig },
    { id: 'QR005', name: 'EdDSA signatures', cat: 'signature', risk: 'high', threat: 'quantum', primitive: 'signature',
      re: B('Ed25519|Ed448|ssh-ed25519|EdDSA'),
      why: 'Modern and fast, but still elliptic-curve based, so quantum-vulnerable.' + IR8547, fix: FIX.sig },
    { id: 'QR006', name: 'DSA signatures', cat: 'signature', risk: 'high', threat: 'quantum', primitive: 'signature',
      re: /(?<![a-z0-9-])(?:DSA|ssh-dss|SHA\d*withDSA)(?![a-z0-9])/i,
      why: 'FIPS 186-5 no longer allows DSA for generating signatures, and it is quantum-vulnerable.', fix: FIX.sig },
    { id: 'QR007', name: 'Undersized RSA / DH / DSA key', cat: 'key-size', risk: 'critical', threat: 'classical', primitive: 'pke',
      re: /(?:(?<![a-z0-9])(?:rsa|dh|dsa|key_?size|keysize|key_?length|keylen|modulus_?length|bits|numbits|genrsa|dhparam)(?![a-z0-9])[^\n\d]{0,24}|initialize\(\s*)(?<!\d)(?:512|768|1024)(?!\d)/i,
      why: 'Keys under 2048 bits are breakable with classical computing today.', fix: 'At least RSA-3072 short term; migrate to ' + FIX.pke },
    { id: 'QR008', name: 'MD5', cat: 'hash', risk: 'critical', threat: 'classical', primitive: 'hash',
      re: B('md5|md5WithRSA(?:Encryption)?|HmacMD5'),
      why: 'Practical collisions since 2004; unsafe for any security use.', fix: FIX.hash },
    { id: 'QR009', name: 'SHA-1', cat: 'hash', risk: 'high', threat: 'classical', primitive: 'hash',
      re: B('sha-?1|sha1WithRSA(?:Encryption)?|sha1WithECDSA|HmacSHA1|SHA1withDSA|ecdsa-with-SHA1'),
      why: 'Practical collisions since 2017 (SHAttered) and chosen-prefix collisions since 2020; NIST disallows it for signatures and is retiring it by 2030.', fix: FIX.hash },
    { id: 'QR010', name: 'DES / 3DES', cat: 'cipher', risk: 'critical', threat: 'classical', primitive: 'block-cipher',
      re: /(?<![A-Za-z0-9])(?:3DES|3des|TripleDES|tripledes|DESede|[Dd][Ee][Ss]-(?:ede3?|cbc|ecb)(?:-cbc)?|DES)(?![A-Za-z0-9])/,
      why: '56-bit DES is brute-forceable; NIST disallowed 3DES encryption after 2023 (64-bit blocks, Sweet32).', fix: FIX.sym },
    { id: 'QR011', name: 'RC4 / RC2 / Blowfish', cat: 'cipher', risk: 'critical', threat: 'classical', primitive: 'stream-cipher',
      re: B('RC4|ARCFOUR|RC2|Blowfish|bf-cbc'),
      why: 'RC4 is broken and banned in TLS (RFC 7465); RC2 and Blowfish are legacy 64-bit-block ciphers (Sweet32).', fix: FIX.sym },
    { id: 'QR012', name: 'ECB cipher mode', cat: 'cipher', risk: 'high', threat: 'classical', primitive: 'block-cipher',
      re: /(?<!RSA\/)(?<![a-z0-9])(?:ECB|modes\.ECB)(?![a-z0-9])/i,
      why: 'ECB leaks patterns in the plaintext; identical blocks encrypt identically.', fix: FIX.sym },
    { id: 'QR013', name: 'Legacy SSL / TLS 1.0-1.1', cat: 'protocol', risk: 'critical', threat: 'classical', primitive: 'protocol',
      re: /(?<![a-z0-9])(?:SSLv2|SSLv3|SSLv23|TLSv1(?:[._][01])?|TLS1_[01]|TLS_1_[01]|VersionTLS1[01]|TLSv1_method|PROTOCOL_TLSv1(?:_1)?)(?![a-z0-9]|[._][1-3])/i,
      why: 'Deprecated by RFC 8996; vulnerable to POODLE, BEAST and downgrade attacks.', fix: FIX.tls },
    { id: 'QR014', name: 'AES-128', cat: 'cipher', risk: 'low', threat: 'quantum', primitive: 'block-cipher',
      re: B('aes[-_]?128'),
      why: "Not broken: NIST keeps AES-128 approved, as Grover's algorithm gives only a limited practical speed-up. CNSA 2.0 (US national security systems) requires AES-256.", fix: 'AES-256-GCM where CNSA 2.0 or decades-long secrecy applies' },
    { id: 'QR015', name: 'Private key committed to source', cat: 'secret', risk: 'critical', threat: 'exposure', primitive: 'private-key',
      re: PK_HEADER, redact: true,
      why: 'Anyone with repo access holds the key. Rotate it and treat it as compromised.', fix: 'Revoke, rotate, store in a secrets manager or HSM' },
    { id: 'QR016', name: 'Non-cryptographic random for secrets', cat: 'randomness', risk: 'medium', threat: 'classical', primitive: 'drbg',
      re: /(?:\bMath\.random\(|\brandom\.(?:random|randint|choice|getrandbits)\(|(?<![\w.])rand\(\)|\bnew Random\()/,
      ctx: /(?:key|token|secret|salt|nonce|\biv\b|passw|otp|session|csrf)/i,
      why: 'Predictable PRNG output used for a security value.', fix: 'crypto.getRandomValues / secrets module / SecureRandom' },
    { id: 'QR100', name: 'ML-KEM / hybrid PQC key exchange', cat: 'pqc', risk: 'safe', threat: 'none', primitive: 'kem',
      re: B('ML-?KEM(?:-?(?:512|768|1024))?|mlkem(?:512|768|1024)?|Kyber(?:512|768|1024)?|X25519MLKEM768|X25519Kyber768(?:Draft00)?|SecP256r1MLKEM768|SecP384r1MLKEM1024'),
      why: 'NIST FIPS 203 post-quantum key encapsulation. Already migrated.', fix: 'Keep. Prefer hybrid during transition.' },
    { id: 'QR101', name: 'ML-DSA / SLH-DSA post-quantum signatures', cat: 'pqc', risk: 'safe', threat: 'none', primitive: 'signature',
      re: B('ML-?DSA(?:-?(?:44|65|87))?|mldsa(?:44|65|87)?|Dilithium[235]?|SLH-?DSA(?:-[a-z0-9]+)*|SPHINCS\\+?|FN-DSA|Falcon-?(?:512|1024)'),
      why: 'NIST FIPS 204 / 205 post-quantum signatures. Already migrated.', fix: 'Keep.' },
  ];

  // Metadata for findings produced by the certificate parser.
  const CERT_RULES = {
    QR020: { id: 'QR020', name: 'Certificate public key', cat: 'certificate', primitive: 'signature' },
    QR021: { id: 'QR021', name: 'Weak certificate signature hash', cat: 'certificate', primitive: 'hash' },
    QR022: { id: 'QR022', name: 'Expired certificate', cat: 'certificate', primitive: 'other' },
  };

  /* ---------------- X.509 / DER parsing (no OpenSSL) ---------------- */

  const OIDS = {
    '1.2.840.113549.1.1.1': 'rsaEncryption', '1.2.840.113549.1.1.4': 'md5WithRSAEncryption',
    '1.2.840.113549.1.1.5': 'sha1WithRSAEncryption', '1.2.840.113549.1.1.10': 'RSASSA-PSS',
    '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption', '1.2.840.113549.1.1.12': 'sha384WithRSAEncryption',
    '1.2.840.113549.1.1.13': 'sha512WithRSAEncryption',
    '1.2.840.10045.2.1': 'ecPublicKey', '1.2.840.10045.4.1': 'ecdsa-with-SHA1',
    '1.2.840.10045.4.3.2': 'ecdsa-with-SHA256', '1.2.840.10045.4.3.3': 'ecdsa-with-SHA384',
    '1.2.840.10045.4.3.4': 'ecdsa-with-SHA512',
    '1.2.840.10045.3.1.7': 'P-256', '1.3.132.0.34': 'P-384', '1.3.132.0.35': 'P-521', '1.3.132.0.10': 'secp256k1',
    '1.3.101.112': 'Ed25519', '1.3.101.113': 'Ed448',
    '1.2.840.10040.4.1': 'DSA', '1.2.840.10040.4.3': 'dsa-with-SHA1',
    '2.16.840.1.101.3.4.3.17': 'ML-DSA-44', '2.16.840.1.101.3.4.3.18': 'ML-DSA-65', '2.16.840.1.101.3.4.3.19': 'ML-DSA-87',
    '2.16.840.1.101.3.4.4.1': 'ML-KEM-512', '2.16.840.1.101.3.4.4.2': 'ML-KEM-768', '2.16.840.1.101.3.4.4.3': 'ML-KEM-1024',
  };
  const oidName = (o) => OIDS[o] || (/^2\.16\.840\.1\.101\.3\.4\.3\.(2\d|3[01])$/.test(o) ? 'SLH-DSA' : o);

  function b64ToBytes(b64) {
    const bin = atob(b64.replace(/[^A-Za-z0-9+/=]/g, ''));
    const u = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
    return u;
  }

  function tlv(b, p) {
    if (p + 2 > b.length) throw new Error('truncated DER');
    const tag = b[p];
    let len = b[p + 1], hdr = 2;
    if (len & 0x80) {
      const n = len & 0x7f;
      if (n < 1 || n > 4) throw new Error('bad DER length');
      len = 0;
      for (let i = 0; i < n; i++) len = len * 256 + b[p + 2 + i];
      hdr = 2 + n;
    }
    const start = p + hdr;
    if (start + len > b.length) throw new Error('truncated DER');
    return { tag, start, len, end: start + len };
  }

  function kids(b, node) {
    const out = [];
    for (let p = node.start; p < node.end;) { const c = tlv(b, p); out.push(c); p = c.end; }
    return out;
  }

  function oid(b, node) {
    const v = b.subarray(node.start, node.end);
    const parts = [Math.floor(v[0] / 40), v[0] % 40];
    let val = 0;
    for (let i = 1; i < v.length; i++) {
      val = val * 128 + (v[i] & 0x7f);
      if (!(v[i] & 0x80)) { parts.push(val); val = 0; }
    }
    return parts.join('.');
  }

  const str = (b, n) => new TextDecoder().decode(b.subarray(n.start, n.end));

  function time(b, n) {
    const s = str(b, n);
    let y, r;
    if (n.tag === 0x17) { const yy = +s.slice(0, 2); y = yy < 50 ? 2000 + yy : 1900 + yy; r = s.slice(2); }
    else { y = +s.slice(0, 4); r = s.slice(4); }
    return new Date(Date.UTC(y, +r.slice(0, 2) - 1, +r.slice(2, 4), +r.slice(4, 6), +r.slice(6, 8), +r.slice(8, 10) || 0));
  }

  function name(b, n) {
    const out = {};
    for (const rdn of kids(b, n)) for (const atv of kids(b, rdn)) {
      const k = kids(b, atv), o = oid(b, k[0]);
      const key = { '2.5.4.3': 'CN', '2.5.4.10': 'O', '2.5.4.6': 'C', '2.5.4.11': 'OU' }[o];
      if (key) out[key] = str(b, k[1]);
    }
    return out;
  }

  function bitLength(b, n) {
    let s = n.start;
    while (s < n.end && b[s] === 0) s++;
    if (s >= n.end) return 0;
    return (n.end - s - 1) * 8 + (32 - Math.clz32(b[s]));
  }

  function parseCertificate(der) {
    const cert = tlv(der, 0);
    const [tbs, sigAlg] = kids(der, cert);
    const t = kids(der, tbs);
    const i = t[0].tag === 0xa0 ? 1 : 0;
    const validity = kids(der, t[i + 3]);
    const spki = kids(der, t[i + 5]);
    const alg = kids(der, spki[0]);
    const keyAlg = oidName(oid(der, alg[0]));
    let curve = null, keyBits = null;
    if (alg[1] && alg[1].tag === 0x06) curve = oidName(oid(der, alg[1]));
    if (keyAlg === 'rsaEncryption') {
      const rsa = tlv(der, spki[1].start + 1);
      keyBits = bitLength(der, kids(der, rsa)[0]);
    }
    return {
      subject: name(der, t[i + 4]), issuer: name(der, t[i + 2]),
      sigAlg: oidName(oid(der, kids(der, sigAlg)[0])), keyAlg, curve, keyBits,
      notBefore: time(der, validity[0]), notAfter: time(der, validity[1]),
    };
  }

  const ymd = (d) => d.toISOString().slice(0, 10);

  function certFindings(file, text, now) {
    const findings = [], certs = [];
    const re = /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g;
    let m;
    while ((m = re.exec(text))) {
      const line = text.slice(0, m.index).split('\n').length;
      let c;
      try { c = parseCertificate(b64ToBytes(m[1])); } catch (e) { continue; }
      const cn = c.subject.CN || c.subject.O || 'unnamed';
      const keyLabel = c.keyAlg === 'rsaEncryption' ? 'RSA-' + c.keyBits : c.keyAlg === 'ecPublicKey' ? 'EC ' + (c.curve || '') : c.keyAlg;
      certs.push({ file, line, cn, issuer: c.issuer.CN || c.issuer.O || '', key: keyLabel, sigAlg: c.sigAlg,
        notBefore: ymd(c.notBefore), notAfter: ymd(c.notAfter), expired: c.notAfter < now });
      const snippet = 'CN=' + cn + ', ' + keyLabel + ', ' + c.sigAlg + ', valid to ' + ymd(c.notAfter);
      const add = (id, risk, threat, why, fix) => findings.push(Object.assign({}, CERT_RULES[id],
        { risk, threat, why, fix, file, line, snippet }));
      const long = c.notAfter.getUTCFullYear() >= 2030 ? ' Valid until ' + c.notAfter.getUTCFullYear() + ': re-issue before then.' : '';
      if (c.keyAlg === 'rsaEncryption' && c.keyBits < 2048) add('QR020', 'critical', 'classical', 'RSA-' + c.keyBits + ' is breakable today.' + long, 'Re-issue with ' + FIX.sig);
      else if (/^(rsaEncryption|ecPublicKey|Ed25519|Ed448|DSA)$/.test(c.keyAlg)) add('QR020', 'high', 'quantum', keyLabel + ' certificate key is quantum-vulnerable.' + long, 'Re-issue with ' + FIX.sig);
      else if (/^(ML-DSA|SLH-DSA)/.test(c.keyAlg)) add('QR020', 'safe', 'none', 'Post-quantum certificate key.', 'Keep.');
      if (/md5/i.test(c.sigAlg)) add('QR021', 'critical', 'classical', 'Signed with MD5: forgeable.', 'Re-issue with SHA-256+');
      else if (/sha1/i.test(c.sigAlg)) add('QR021', 'high', 'classical', 'Signed with SHA-1: collision attacks are practical.', 'Re-issue with SHA-256+');
      if (c.notAfter < now) add('QR022', 'medium', 'hygiene', 'Expired on ' + ymd(c.notAfter) + '.', 'Renew or remove');
    }
    return { findings, certs };
  }

  /* ---------------- Text scanning ---------------- */

  function scanText(file, text, opts) {
    const now = (opts && opts.now) || new Date();
    const findings = [];
    const lines = String(text).split(/\r?\n/);
    lines.forEach((raw, i) => {
      if (raw.includes('qready-ignore')) return;
      const line = raw.length > 4000 ? raw.slice(0, 4000) : raw;
      for (const r of RULES) {
        if (!r.re.test(line) || (r.ctx && !r.ctx.test(line))) continue;
        const snippet = r.redact ? '[private key header redacted]' : line.trim().slice(0, 160);
        findings.push({ id: r.id, name: r.name, cat: r.cat, risk: r.risk, threat: r.threat, primitive: r.primitive,
          why: r.why, fix: r.fix, file, line: i + 1, snippet });
      }
    });
    const c = text.includes('BEGIN CERTIFICATE') ? certFindings(file, text, now) : { findings: [], certs: [] };
    return { findings: findings.concat(c.findings), certificates: c.certs, lines: lines.length };
  }

  /* ---------------- Scoring, roadmap, report ---------------- */

  const order = (r) => RISKS.indexOf(r);

  function summarize(findings) {
    const counts = { critical: 0, high: 0, medium: 0, low: 0, safe: 0 };
    const files = new Set();
    let quantum = 0, classical = 0;
    for (const f of findings) {
      counts[f.risk]++;
      if (f.risk !== 'safe') files.add(f.file);
      if (f.threat === 'quantum') quantum++;
      if (f.threat === 'classical' || f.threat === 'exposure') classical++;
    }
    return { counts, total: findings.length - counts.safe, filesAffected: files.size, quantumVulnerable: quantum, brokenToday: classical, pqcReady: counts.safe };
  }

  function scoreOf(findings) {
    const groups = {};
    for (const f of findings) if (f.risk !== 'safe') {
      const k = f.id + ':' + f.risk;
      groups[k] = groups[k] || { risk: f.risk, n: 0 };
      groups[k].n++;
    }
    let penalty = 0;
    for (const g of Object.values(groups)) penalty += WEIGHT[g.risk] * (1 + Math.log2(g.n));
    const score = Math.round(100 * Math.exp(-penalty / 60));
    const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 55 ? 'C' : score >= 35 ? 'D' : 'F';
    return { score, grade };
  }

  const PHASES = [
    { key: 'p1', title: 'Fix what is broken today', goal: 'Remove algorithms that classical attackers can already break, and rotate exposed keys.',
      test: (f) => f.threat === 'classical' || f.threat === 'exposure' || f.threat === 'hygiene' },
    { key: 'p2', title: 'Stop harvest now, decrypt later', goal: 'Move key exchange to hybrid ML-KEM so traffic recorded today stays secret.',
      test: (f) => f.cat === 'key-exchange' },
    { key: 'p3', title: 'Move public keys, signatures and PKI to PQC', goal: 'Replace RSA, ECDSA, EdDSA and DSA with ML-DSA / ML-KEM; re-issue certificates.',
      test: (f) => ['public-key', 'signature', 'certificate'].includes(f.cat) },
    { key: 'p4', title: 'Harden symmetric crypto and build crypto-agility', goal: 'Use 256-bit symmetric keys and route all crypto through one swappable layer.',
      test: () => true },
  ];

  function roadmap(findings) {
    const phases = PHASES.map((p) => ({ key: p.key, title: p.title, goal: p.goal, items: [], count: 0 }));
    const byKey = {};
    for (const f of findings) {
      if (f.risk === 'safe') continue;
      const pi = PHASES.findIndex((p) => p.test(f));
      const k = pi + '|' + f.id + '|' + f.risk;
      if (!byKey[k]) { byKey[k] = { id: f.id, name: f.name, risk: f.risk, fix: f.fix, count: 0, files: [] }; phases[pi].items.push(byKey[k]); }
      byKey[k].count++;
      phases[pi].count++;
      if (!byKey[k].files.includes(f.file)) byKey[k].files.push(f.file);
    }
    for (const p of phases) p.items.sort((a, b) => order(a.risk) - order(b.risk) || b.count - a.count);
    return phases;
  }

  function buildReport(files, opts) {
    opts = opts || {};
    let findings = [], certificates = [], lines = 0;
    for (const f of files) {
      const r = scanText(f.path, f.text, opts);
      findings = findings.concat(r.findings);
      certificates = certificates.concat(r.certificates);
      lines += r.lines;
    }
    findings.sort((a, b) => order(a.risk) - order(b.risk) || (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line));
    return Object.assign({ tool: 'Q-Ready', version: VERSION, generatedAt: new Date().toISOString(), target: opts.name || 'project',
      filesScanned: files.length, linesScanned: lines, findings, certificates, summary: summarize(findings), roadmap: roadmap(findings) },
      scoreOf(findings));
  }

  /** Mosca's inequality: if X (shelf life) + Y (migration time) > Z (years to a cryptographically relevant attack), data is exposed. */
  function mosca(x, y, z) { return { exposed: x + y > z, gap: x + y - z }; }

  /* ---------------- Exports ---------------- */

  function uuid() {
    if (typeof crypto !== 'undefined' && crypto.randomUUID) return crypto.randomUUID();
    return 'xxxxxxxx-xxxx-4xxx-8xxx-xxxxxxxxxxxx'.replace(/x/g, () => ((Math.random() * 16) | 0).toString(16)); // qready-ignore (fallback id only)
  }

  function toCBOM(report) {
    const comps = {};
    for (const f of report.findings) {
      const ref = 'crypto/' + f.id + '/' + f.risk;
      if (!comps[ref]) {
        const c = { type: 'cryptographic-asset', 'bom-ref': ref, name: f.name, cryptoProperties: {} };
        if (f.primitive === 'protocol') c.cryptoProperties = { assetType: 'protocol', protocolProperties: { type: 'tls' } };
        else if (f.primitive === 'private-key') c.cryptoProperties = { assetType: 'related-crypto-material', relatedCryptoMaterialProperties: { type: 'private-key' } };
        else {
          // 0 = quantum-vulnerable; AES-128 is the definition of NIST category 1. PQC levels depend on the
          // parameter set (ML-KEM-512 is 1, ML-KEM-768 is 3), which a merged component cannot state, so omit it.
          const ap = { primitive: f.primitive };
          if (f.risk !== 'safe') ap.nistQuantumSecurityLevel = f.id === 'QR014' ? 1 : 0;
          c.cryptoProperties = { assetType: 'algorithm', algorithmProperties: ap };
        }
        c.evidence = { occurrences: [] };
        c.properties = [{ name: 'qready:risk', value: f.risk }, { name: 'qready:threat', value: f.threat }, { name: 'qready:recommendation', value: f.fix }];
        comps[ref] = c;
      }
      comps[ref].evidence.occurrences.push({ location: f.file, line: f.line });
    }
    return {
      bomFormat: 'CycloneDX', specVersion: '1.6', serialNumber: 'urn:uuid:' + uuid(), version: 1,
      metadata: { timestamp: report.generatedAt, tools: { components: [{ type: 'application', name: 'qready', version: VERSION }] },
        component: { type: 'application', name: report.target }, properties: [{ name: 'qready:score', value: String(report.score) }] },
      components: Object.values(comps),
    };
  }

  function toSarif(report) {
    const used = {};
    const results = [];
    for (const f of report.findings) {
      if (f.risk === 'safe') continue;
      used[f.id] = used[f.id] || { id: f.id, name: f.name.replace(/[^A-Za-z0-9]+/g, ''), shortDescription: { text: f.name },
        help: { text: f.why + ' Fix: ' + f.fix }, properties: { 'security-severity': SEVERITY[f.risk], tags: ['security', 'cryptography', f.threat] } };
      results.push({ ruleId: f.id, level: f.risk === 'medium' ? 'warning' : f.risk === 'low' ? 'note' : 'error',
        message: { text: f.name + ' (' + f.risk + '): ' + f.why + ' Fix: ' + f.fix },
        locations: [{ physicalLocation: { artifactLocation: { uri: f.file }, region: { startLine: f.line } } }] });
    }
    return { $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0',
      runs: [{ tool: { driver: { name: 'Q-Ready', version: VERSION, informationUri: 'https://github.com/MadhuKoppu/qready-scanner', rules: Object.values(used) } }, results }] };
  }

  const cell = (s) => String(s).replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');

  function toMarkdown(report, opts) {
    const max = (opts && opts.maxRows) || 50;
    const s = report.summary, c = s.counts;
    const out = [];
    out.push('## Q-Ready crypto scan: ' + report.score + '/100 (grade ' + report.grade + ')', '');
    out.push(report.filesScanned + ' files and ' + report.linesScanned + ' lines scanned. ' + s.total + ' findings in ' + s.filesAffected + ' files: ' +
      s.brokenToday + ' broken today, ' + s.quantumVulnerable + ' quantum-vulnerable. ' + s.pqcReady + ' post-quantum usages found.', '');
    out.push('| Critical | High | Medium | Low | PQC-ready |', '|---:|---:|---:|---:|---:|', '| ' + [c.critical, c.high, c.medium, c.low, c.safe].join(' | ') + ' |', '');
    const rows = report.findings.filter((f) => f.risk !== 'safe');
    if (rows.length) {
      out.push('### Findings', '', '| Risk | Finding | Location | Recommended fix |', '|---|---|---|---|');
      for (const f of rows.slice(0, max)) out.push('| ' + f.risk + ' | ' + cell(f.name) + ' | `' + cell(f.file) + ':' + f.line + '` | ' + cell(f.fix) + ' |');
      if (rows.length > max) out.push('', '_' + (rows.length - max) + ' more findings in the full report artifact._');
      out.push('');
    }
    out.push('### Migration roadmap', '');
    report.roadmap.forEach((p, i) => {
      out.push((i + 1) + '. **' + p.title + '** (' + p.count + ' findings): ' + p.goal);
      for (const it of p.items.slice(0, 6)) out.push('   - ' + it.name + ' x' + it.count + ' -> ' + it.fix);
    });
    if (report.certificates.length) {
      out.push('', '### Certificates', '', '| Subject | Key | Signature | Valid to | File |', '|---|---|---|---|---|');
      for (const k of report.certificates) out.push('| ' + cell(k.cn) + ' | ' + cell(k.key) + ' | ' + cell(k.sigAlg) + ' | ' + k.notAfter + (k.expired ? ' (expired)' : '') + ' | `' + cell(k.file) + ':' + k.line + '` |');
    }
    out.push('', '_CBOM (CycloneDX 1.6), SARIF and JSON reports are attached as workflow artifacts._');
    return out.join('\n');
  }

  return { VERSION, RISKS, RULES, scanText, parseCertificate, buildReport, scoreOf, roadmap, mosca, toCBOM, toSarif, toMarkdown };
});
