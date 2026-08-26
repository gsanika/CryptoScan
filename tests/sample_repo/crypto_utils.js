// Sample JS module with real crypto usage — used as scanner test fixture.
const crypto = require('crypto');

function encryptData(key, iv, plaintext) {
  const cipher = crypto.createCipheriv('aes-256-cbc', key, iv);
  let encrypted = cipher.update(plaintext, 'utf8', 'hex');
  encrypted += cipher.final('hex');
  return encrypted;
}

function signMessage(privateKey, data) {
  const signer = crypto.createSign('RSA-SHA256');
  signer.update(data);
  return signer.sign(privateKey, 'hex');
}

function weakHash(data) {
  return crypto.createHash('sha1').update(data).digest('hex');
}

function deriveKey(password, salt) {
  return crypto.pbkdf2Sync(password, salt, 100000, 32, 'sha256');
}
