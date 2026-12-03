// Run with: node --test tests/   (Node's built-in test runner, no packages)
'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const Q = require('../scanner/core.js');

const ids = (text) => Q.scanText('t.txt', text).findings.map((f) => f.id);

test('flags classically broken algorithms', () => {
  assert.ok(ids('h = hashlib.md5(x)').includes('QR008'));
  assert.ok(ids("crypto.createHash('sha1')").includes('QR009'));
  assert.ok(ids("createCipheriv('des-ede3-cbc', k, iv)").includes('QR010'));
  assert.ok(ids('ssl_ciphers RC4-SHA;').includes('QR011'));
  assert.ok(ids('Cipher.getInstance("AES/ECB/PKCS5Padding")').includes('QR012'));
  assert.ok(ids('rsa.generate_private_key(public_exponent=65537, key_size=1024)').includes('QR007'));
});

test('flags quantum-vulnerable public-key crypto', () => {
  assert.ok(ids('KeyPairGenerator.getInstance("RSA")').includes('QR003'));
  assert.ok(ids('Signature.getInstance("SHA256withECDSA")').includes('QR004'));
  assert.ok(ids("crypto.createECDH('prime256v1')").includes('QR002'));
  assert.ok(ids('KexAlgorithms curve25519-sha256').includes('QR002'));
  assert.ok(ids('ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;').includes('QR002'), 'ECDHE cipher suite');
  assert.ok(ids('use ECDH for key agreement').includes('QR002'), 'ECDH mid-line');
  assert.ok(ids('ECDH_compute_key(buf)').includes('QR002'));
  assert.ok(ids('HostKeyAlgorithms ssh-ed25519').includes('QR005'));
});

test('TLS version handling', () => {
  assert.ok(ids('ssl_protocols TLSv1 TLSv1.1;').includes('QR013'));
  assert.ok(!ids('ssl_protocols TLSv1.2 TLSv1.3;').includes('QR013'));
  assert.ok(!ids('MinVersion: tls.VersionTLS13').includes('QR013'));
});

test('does not confuse post-quantum names with classical ones', () => {
  assert.deepStrictEqual(ids('tls.X25519MLKEM768').filter((i) => i !== 'QR100'), []);
  assert.deepStrictEqual(ids('alg = "ML-DSA-65"').filter((i) => i !== 'QR101'), []);
  assert.ok(ids('ML-KEM-768').includes('QR100'));
  assert.ok(!ids('ECDHE-RSA-AES256').includes('QR001'), 'ECDHE-RSA is not finite-field DHE');
  assert.ok(!ids('ecdh.computeSecret(pub)').includes('QR002'), 'variable named ecdh');
});

test('insecure random only when used for a secret', () => {
  assert.ok(ids('const token = Math.random().toString(36)').includes('QR016'));
  assert.ok(!ids('const jitter = Math.random() * 100').includes('QR016'));
});

test('qready-ignore suppresses a line', () => {
  assert.deepStrictEqual(ids('md5(x) // qready-ignore legacy checksum'), []);
});

test('private keys are redacted in the snippet', () => {
  const hdr = '-----BEGIN ' + 'RSA PRIVATE KEY-----';
  const f = Q.scanText('k.pem', hdr).findings.find((x) => x.id === 'QR015');
  assert.ok(f);
  assert.ok(!f.snippet.includes('BEGIN'));
});

test('parses an X.509 certificate without OpenSSL', () => {
  const pem = fs.readFileSync(path.join(__dirname, '..', 'samples/vulnerable-app/certs/payments-api.crt'), 'utf8');
  const r = Q.scanText('c.crt', pem);
  assert.strictEqual(r.certificates.length, 1);
  const c = r.certificates[0];
  assert.strictEqual(c.cn, 'payments-api.example.internal');
  assert.strictEqual(c.key, 'RSA-2048');
  assert.strictEqual(c.sigAlg, 'sha256WithRSAEncryption');
  assert.ok(r.findings.some((f) => f.id === 'QR020' && f.risk === 'high'));
});

test('score, roadmap and exports', () => {
  const clean = Q.buildReport([{ path: 'a.js', text: 'const x = 1;' }]);
  assert.strictEqual(clean.score, 100);
  assert.strictEqual(clean.grade, 'A');
  const bad = Q.buildReport([{ path: 'b.py', text: 'hashlib.md5(x)\nrsa.generate_private_key(key_size=1024)' }]);
  assert.ok(bad.score < 75);
  assert.strictEqual(bad.roadmap.length, 4);
  assert.ok(bad.roadmap[0].count >= 2);
  const bom = Q.toCBOM(bad);
  assert.strictEqual(bom.bomFormat, 'CycloneDX');
  assert.ok(bom.components.every((c) => c.type === 'cryptographic-asset'));
  const sarif = Q.toSarif(bad);
  assert.strictEqual(sarif.version, '2.1.0');
  assert.ok(sarif.runs[0].results.length >= 2);
  assert.match(Q.toMarkdown(bad), /Migration roadmap/);
});

test('CBOM quantum security levels are not overstated', () => {
  const r = Q.buildReport([{ path: 'a.go', text: 'mlkem512.GenerateKey()\naes128 := x\nrsa.GenerateKey(r, 4096)' }]);
  const lv = (id) => Q.toCBOM(r).components.find((c) => c['bom-ref'].includes(id)).cryptoProperties.algorithmProperties.nistQuantumSecurityLevel;
  assert.strictEqual(lv('QR100'), undefined, 'PQC level depends on the parameter set');
  assert.strictEqual(lv('QR014'), 1, 'AES-128 defines NIST category 1');
  assert.strictEqual(lv('QR003'), 0);
});

test("Mosca's inequality", () => {
  assert.deepStrictEqual(Q.mosca(10, 5, 12), { exposed: true, gap: 3 });
  assert.strictEqual(Q.mosca(2, 3, 12).exposed, false);
});
