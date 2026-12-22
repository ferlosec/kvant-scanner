const crypto = require('crypto');
const ALGO = 'des-ede3-cbc';
const BITS = 2048;
const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: BITS });
const c = crypto.createCipheriv('des-ede3-cbc', key, iv);
const h = crypto.createHash('sha256');
