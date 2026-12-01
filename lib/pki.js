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

const selfSigned = (name, keys) => {
    const cert = forge.pki.createCertificate();
    cert.publicKey = forge.pki.publicKeyFromPem(keys.publicKey);
    cert.serialNumber = newSerial();
    cert.validity.notBefore = new Date(Date.now() - 60 * 1000);
    cert.validity.notAfter = new Date(Date.now() + 30 * 24 * 3600 * 1000);
    cert.setSubject(nodeSubject(name));
    cert.setIssuer([{ name: 'commonName', value: 'Rogue CA' }, { name: 'organizationName', value: 'RGR mesh' }]);
    cert.setExtensions([{ name: 'subjectAltName', altNames: [{ type: 2, value: hostName(name) }] }]);
    cert.sign(forge.pki.privateKeyFromPem(keys.privateKey), forge.md.sha256.create());
    return new crypto.X509Certificate(forge.pki.certificateToPem(cert));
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
    selfSigned,
    checkCertificate,
};
