const crypto = require('crypto');
const forge = require('node-forge');

const hostName = (name) => `node-${name.toLowerCase()}.mesh`;

const commonName = (subject) => subject.split('\n').find((line) => line.startsWith('CN='))?.slice(3);

const serialKey = (serial) => BigInt(`0x${serial}`).toString(16).toUpperCase();

const newSerial = () => `4${crypto.randomBytes(9).toString('hex').slice(1)}`;

const generateKeys = () => crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});

const nodeSubject = (name) => [
    { name: 'commonName', value: hostName(name) },
    { name: 'organizationName', value: 'RGR mesh' },
];

const createCsr = (name, keys) => {
    const csr = forge.pki.createCertificationRequest();
    csr.publicKey = forge.pki.publicKeyFromPem(keys.publicKey);
    csr.setSubject(nodeSubject(name));
    csr.sign(forge.pki.privateKeyFromPem(keys.privateKey), forge.md.sha256.create());
    return forge.pki.certificationRequestToPem(csr);
};

const checkCertificate = (cert, root, expectedName) => {
    if (!cert.checkIssued(root) || !cert.verify(root.publicKey)) {
        return { ok: false, reason: `certificate is issued by "${commonName(cert.issuer)}", not by the trusted root "${commonName(root.subject)}"` };
    }
    const now = Date.now();
    if (now < Date.parse(cert.validFrom) || now > Date.parse(cert.validTo)) {
        return { ok: false, reason: `certificate is outside its validity period ${cert.validFrom} - ${cert.validTo}` };
    }
    if (!cert.checkHost(hostName(expectedName))) {
        return { ok: false, reason: `certificate belongs to ${commonName(cert.subject)}, expected ${hostName(expectedName)}` };
    }
    return { ok: true };
};

module.exports = {
    hostName,
    commonName,
    serialKey,
    newSerial,
    generateKeys,
    nodeSubject,
    createCsr,
    checkCertificate,
};
