const crypto = require('crypto');
const express = require('express');
const forge = require('node-forge');
const fs = require('fs');
const path = require('path');
const topology = require('./topology.json');
const pki = require('./lib/pki');

const port = Number(process.env.CA_PORT || topology.ca.port);
const DATA = path.join(__dirname, 'data', 'ca');
const KEY_FILE = path.join(DATA, 'root-key.pem');
const CERT_FILE = path.join(DATA, 'root-cert.pem');
const ISSUED_FILE = path.join(DATA, 'issued.json');
const DAY = 24 * 3600 * 1000;

const createRoot = () => {
    const keys = pki.generateKeys();
    const cert = forge.pki.createCertificate();
    const subject = [
        { name: 'commonName', value: 'RGR Root CA' },
        { name: 'organizationName', value: 'RGR mesh' },
    ];
    cert.publicKey = forge.pki.publicKeyFromPem(keys.publicKey);
    cert.serialNumber = pki.newSerial();
    cert.validity.notBefore = new Date(Date.now() - 60 * 1000);
    cert.validity.notAfter = new Date(Date.now() + 5 * 365 * DAY);
    cert.setSubject(subject);
    cert.setIssuer(subject);
    cert.setExtensions([
        { name: 'basicConstraints', cA: true, critical: true },
        { name: 'keyUsage', keyCertSign: true, cRLSign: true, critical: true },
        { name: 'subjectKeyIdentifier' },
    ]);
    cert.sign(forge.pki.privateKeyFromPem(keys.privateKey), forge.md.sha256.create());
    fs.mkdirSync(DATA, { recursive: true });
    fs.writeFileSync(KEY_FILE, keys.privateKey, { mode: 0o600 });
    fs.writeFileSync(CERT_FILE, forge.pki.certificateToPem(cert));
    console.log('created a new self-signed root certificate "RGR Root CA"');
};

if (!fs.existsSync(KEY_FILE) || !fs.existsSync(CERT_FILE)) {
    createRoot();
}

const rootPem = fs.readFileSync(CERT_FILE, 'utf8');
const rootCert = forge.pki.certificateFromPem(rootPem);
const rootKey = forge.pki.privateKeyFromPem(fs.readFileSync(KEY_FILE, 'utf8'));
const root = new crypto.X509Certificate(rootPem);

let issued = {};
try {
    issued = JSON.parse(fs.readFileSync(ISSUED_FILE, 'utf8'));
} catch(e) {
    issued = {};
}

const saveIssued = () => fs.writeFileSync(ISSUED_FILE, JSON.stringify(issued, null, 2));

const issue = (name, csr) => {
    const cert = forge.pki.createCertificate();
    cert.publicKey = csr.publicKey;
    cert.serialNumber = pki.newSerial();
    cert.validity.notBefore = new Date(Date.now() - 60 * 1000);
    cert.validity.notAfter = new Date(Date.now() + 30 * DAY);
    cert.setSubject(csr.subject.attributes);
    cert.setIssuer(rootCert.subject.attributes);
    cert.setExtensions([
        { name: 'basicConstraints', cA: false },
        { name: 'keyUsage', digitalSignature: true, keyEncipherment: true, critical: true },
        { name: 'extKeyUsage', serverAuth: true, clientAuth: true },
        { name: 'subjectAltName', altNames: [{ type: 2, value: pki.hostName(name) }] },
        { name: 'authorityKeyIdentifier', keyIdentifier: rootCert.generateSubjectKeyIdentifier().getBytes() },
    ]);
    cert.sign(rootKey, forge.md.sha256.create());
    return forge.pki.certificateToPem(cert);
};

const app = express();
app.use(express.json());

app.get('/root', (req, res) => {
    res.type('application/x-pem-file').send(rootPem);
});

app.post('/issue', (req, res) => {
    const { name, csr: csrPem } = req.body;
    if (!topology.nodes[name]) {
        return res.status(400).json({ error: `unknown node ${name}` });
    }
    let csr;
    try {
        csr = forge.pki.certificationRequestFromPem(csrPem);
    } catch(e) {
        return res.status(400).json({ error: 'CSR is not valid PEM' });
    }
    if (!csr.verify()) {
        return res.status(400).json({ error: 'CSR signature is invalid' });
    }
    if (csr.subject.getField('CN')?.value !== pki.hostName(name)) {
        return res.status(400).json({ error: `CSR subject must be ${pki.hostName(name)}` });
    }
    const pem = issue(name, csr);
    const cert = new crypto.X509Certificate(pem);
    issued[pki.serialKey(cert.serialNumber)] = {
        name,
        host: pki.hostName(name),
        issuedAt: new Date().toISOString(),
        validTo: new Date(cert.validTo).toISOString(),
        revokedAt: null,
    };
    saveIssued();
    console.log(`issued ${pki.hostName(name)}, serial ${cert.serialNumber}, valid until ${cert.validTo}`);
    res.json({ certificate: pem });
});

app.post('/verify', (req, res) => {
    let cert;
    try {
        cert = new crypto.X509Certificate(req.body.certificate);
    } catch(e) {
        return res.json({ status: 'invalid', reason: 'not an X.509 certificate' });
    }
    const subject = pki.commonName(cert.subject);
    const answer = (status, reason) => {
        console.log(`verify ${subject} serial ${cert.serialNumber}: ${status}${reason ? `, ${reason}` : ''}`);
        res.json({ status, reason, subject, serial: cert.serialNumber, validTo: cert.validTo });
    };
    if (!cert.checkIssued(root) || !cert.verify(root.publicKey)) {
        return answer('invalid', 'signature does not match the RGR Root CA');
    }
    const record = issued[pki.serialKey(cert.serialNumber)];
    if (!record) {
        return answer('unknown', 'this CA has no record of the serial number');
    }
    if (record.revokedAt) {
        return answer('revoked', `revoked at ${record.revokedAt}`);
    }
    if (Date.now() > Date.parse(cert.validTo)) {
        return answer('expired');
    }
    answer('good');
});

app.post('/revoke', (req, res) => {
    const { name } = req.body;
    const serials = Object.entries(issued)
        .filter(([, record]) => record.name === name && !record.revokedAt)
        .map(([serial]) => serial);
    for (const serial of serials) {
        issued[serial].revokedAt = new Date().toISOString();
        console.log(`revoked ${issued[serial].host}, serial ${serial}`);
    }
    saveIssued();
    res.json({ revoked: serials });
});

app.get('/certificates', (req, res) => {
    res.json(issued);
});

app.listen(port, '127.0.0.1', () => {
    console.log(`certificate authority listening on http://127.0.0.1:${port}, root SHA-256 ${root.fingerprint256.slice(0, 23)}`);
});
