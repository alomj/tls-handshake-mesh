const crypto = require('crypto');

const SUITE = 'TLS_RSA_WITH_AES_256_GCM_SHA256';

const hmac = (key, data) => crypto.createHmac('sha256', key).update(data).digest();

const prf = (secret, label, seed, length) => {
    const labelSeed = Buffer.concat([Buffer.from(label), seed]);
    const output = [];
    let size = 0;
    let a = labelSeed;
    while (size < length) {
        a = hmac(secret, a);
        const chunk = hmac(secret, Buffer.concat([a, labelSeed]));
        output.push(chunk);
        size += chunk.length;
    }
    return Buffer.concat(output).subarray(0, length);
};

const deriveKeys = (premaster, clientRandom, serverRandom) => {
    const master = prf(premaster, 'master secret', Buffer.concat([clientRandom, serverRandom]), 48);
    const block = prf(master, 'key expansion', Buffer.concat([serverRandom, clientRandom]), 72);
    return {
        master,
        clientKey: block.subarray(0, 32),
        serverKey: block.subarray(32, 64),
        clientIv: block.subarray(64, 68),
        serverIv: block.subarray(68, 72),
    };
};

const nonce = (iv, seq) => {
    const value = Buffer.alloc(12);
    iv.copy(value, 0);
    value.writeBigUInt64BE(BigInt(seq), 4);
    return value;
};

const sealWith = (key, iv, aad, plaintext) => {
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    cipher.setAAD(aad);
    const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    return Buffer.concat([encrypted, cipher.getAuthTag()]);
};

const openWith = (key, iv, aad, sealed) => {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAAD(aad);
    decipher.setAuthTag(sealed.subarray(sealed.length - 16));
    return Buffer.concat([decipher.update(sealed.subarray(0, sealed.length - 16)), decipher.final()]);
};

const seal = (key, iv, seq, aad, plaintext) => sealWith(key, nonce(iv, seq), aad, plaintext);

const open = (key, iv, seq, aad, sealed) => openWith(key, nonce(iv, seq), aad, sealed);

const sealGroup = (key, aad, plaintext) => {
    const iv = crypto.randomBytes(12);
    return Buffer.concat([iv, sealWith(key, iv, aad, plaintext)]);
};

const openGroup = (key, aad, sealed) => openWith(key, sealed.subarray(0, 12), aad, sealed.subarray(12));

const verifyData = (master, label, transcript) => {
    const hash = crypto.createHash('sha256').update(Buffer.concat(transcript)).digest();
    return prf(master, label, hash, 12);
};

const OAEP = { padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' };

const encryptPremaster = (publicKey, premaster) => crypto.publicEncrypt({ key: publicKey, ...OAEP }, premaster);

const decryptPremaster = (privateKey, encrypted) => crypto.privateDecrypt({ key: privateKey, ...OAEP }, encrypted);

const newPremaster = () => Buffer.concat([Buffer.from([3, 3]), crypto.randomBytes(46)]);

module.exports = {
    SUITE,
    prf,
    deriveKeys,
    seal,
    open,
    sealGroup,
    openGroup,
    verifyData,
    encryptPremaster,
    decryptPremaster,
    newPremaster,
};
