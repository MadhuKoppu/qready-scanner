// Sample (intentionally vulnerable) payments module used to demo Q-Ready.
const crypto = require('crypto');
const jwt = require('jsonwebtoken');

function encryptCard(pan, key) {
  const cipher = crypto.createCipheriv('des-ede3-cbc', key, Buffer.alloc(8));
  return cipher.update(pan, 'utf8', 'hex') + cipher.final('hex');
}

function receiptChecksum(body) {
  return crypto.createHash('sha1').update(body).digest('hex');
}

function sharedSecret(peerPublicKey) {
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.generateKeys();
  return ecdh.computeSecret(peerPublicKey);
}

function signReceipt(payload, privateKey) {
  return jwt.sign(payload, privateKey, { algorithm: 'RS256' });
}

function resetToken() {
  return Math.random().toString(36).slice(2); // used as password reset token
}

module.exports = { encryptCard, receiptChecksum, sharedSecret, signReceipt, resetToken };
