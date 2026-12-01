const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const app = express();
app.use(express.json());
app.use(express.static(__dirname));

const SANDBOX = path.join(__dirname, 'sandbox');
const OTA_DIR = path.join(SANDBOX, 'ota');
const BUILD_DIR = path.join(SANDBOX, 'build');

function ensureKeys() {
  fs.mkdirSync(OTA_DIR, { recursive: true });
  const oemPriv = path.join(OTA_DIR, 'oem_private.pem');
  const oemPub = path.join(OTA_DIR, 'oem_public.pem');
  const attackerPriv = path.join(OTA_DIR, 'attacker_private.pem');
  const attackerPub = path.join(OTA_DIR, 'attacker_public.pem');
  if (!fs.existsSync(oemPriv)) {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    fs.writeFileSync(oemPriv, privateKey.export({ type: 'pkcs8', format: 'pem' }));
    fs.writeFileSync(oemPub, publicKey.export({ type: 'spki', format: 'pem' }));
  }
  if (!fs.existsSync(attackerPriv)) {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    fs.writeFileSync(attackerPriv, privateKey.export({ type: 'pkcs8', format: 'pem' }));
    fs.writeFileSync(attackerPub, publicKey.export({ type: 'spki', format: 'pem' }));
  }
}

function ensurePackage() {
  fs.mkdirSync(OTA_DIR, { recursive: true });
  const pkgPath = path.join(OTA_DIR, 'ota_package.bin');
  if (!fs.existsSync(pkgPath)) {
    const content = JSON.stringify({
      device: 'NovaMobile-ModelX',
      targetVersion: '14.2.0',
      rollbackIndex: 7,
      buildId: 'NMT-2026-11-REL-042',
      payload: 'SIMULATED_FIRMWARE_PAYLOAD_' + 'A'.repeat(256)
    });
    fs.writeFileSync(pkgPath, content);
  }
}

function ensureBuildArtifact() {
  const artifactPath = path.join(BUILD_DIR, 'staged_build_artifact.bin');
  if (!fs.existsSync(artifactPath)) {
    fs.mkdirSync(BUILD_DIR, { recursive: true });
    fs.writeFileSync(artifactPath, 'STAGED_BUILD_ARTIFACT::signing-pipeline-intermediate::' + crypto.randomBytes(64).toString('hex'));
  }
}

ensureKeys();
ensurePackage();
ensureBuildArtifact();

// ---- Lab 2: symmetric encryption lab (AES-256-GCM / AES-256-CBC / ChaCha20-Poly1305) over user-supplied text or the staged build artifact ----
const ALGO_SPEC = {
  'aes-256-gcm':       { keyLen: 32, ivLen: 12, authenticated: true },
  'aes-256-cbc':       { keyLen: 32, ivLen: 16, authenticated: false },
  'chacha20-poly1305': { keyLen: 32, ivLen: 12, authenticated: true }
};

app.post('/api/aes/encrypt', (req, res) => {
  try {
    const { plaintext, algorithm } = req.body || {};
    const spec = ALGO_SPEC[algorithm];
    if (!spec) return res.status(400).json({ error: `Unsupported algorithm: ${algorithm}` });

    const data = plaintext && plaintext.length
      ? Buffer.from(plaintext, 'utf8')
      : fs.readFileSync(path.join(BUILD_DIR, 'staged_build_artifact.bin'));

    const key = crypto.randomBytes(spec.keyLen);
    const iv = crypto.randomBytes(spec.ivLen);
    const cipherOpts = algorithm === 'chacha20-poly1305' ? { authTagLength: 16 } : undefined;
    const cipher = crypto.createCipheriv(algorithm, key, iv, cipherOpts);
    const ciphertext = Buffer.concat([cipher.update(data), cipher.final()]);
    const tag = spec.authenticated ? cipher.getAuthTag() : null;

    res.json({
      algorithm,
      plaintextPreview: data.toString('utf8').slice(0, 120),
      key: key.toString('hex'),
      iv: iv.toString('hex'),
      ciphertext: ciphertext.toString('hex'),
      tag: tag ? tag.toString('hex') : null,
      authenticated: spec.authenticated
    });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.post('/api/aes/decrypt', (req, res) => {
  try {
    const { algorithm, key, iv, ciphertext, tag } = req.body;
    const spec = ALGO_SPEC[algorithm];
    if (!spec) return res.status(400).json({ error: `Unsupported algorithm: ${algorithm}` });

    const decipherOpts = algorithm === 'chacha20-poly1305' ? { authTagLength: 16 } : undefined;
    const decipher = crypto.createDecipheriv(algorithm, Buffer.from(key, 'hex'), Buffer.from(iv, 'hex'), decipherOpts);
    if (spec.authenticated) decipher.setAuthTag(Buffer.from(tag, 'hex'));
    const plaintext = Buffer.concat([
      decipher.update(Buffer.from(ciphertext, 'hex')),
      decipher.final()
    ]);
    res.json({ success: true, plaintext: plaintext.toString('utf8') });
  } catch (e) {
    res.json({ success: false, error: 'Decryption/authentication failed: ' + e.message });
  }
});

// ---- Lab 3: OTA package signing (ECDSA P-256) ----
app.get('/api/ota/package', (req, res) => {
  const pkg = fs.readFileSync(path.join(OTA_DIR, 'ota_package.bin'));
  res.json({ package: pkg.toString('utf8'), sha256: crypto.createHash('sha256').update(pkg).digest('hex') });
});

app.post('/api/ota/sign', (req, res) => {
  try {
    const { useAttackerKey, tamperAfterSigning } = req.body || {};
    let pkg = fs.readFileSync(path.join(OTA_DIR, 'ota_package.bin'));
    const keyFile = useAttackerKey ? 'attacker_private.pem' : 'oem_private.pem';
    const privateKey = crypto.createPrivateKey(fs.readFileSync(path.join(OTA_DIR, keyFile)));
    const signature = crypto.sign('sha256', pkg, { key: privateKey, dsaEncoding: 'der' });

    let deliveredPackage = pkg;
    if (tamperAfterSigning) {
      const tampered = Buffer.from(pkg);
      tampered[10] = tampered[10] ^ 0xff;
      deliveredPackage = tampered;
    }

    res.json({
      signedWith: useAttackerKey ? 'attacker_key' : 'oem_key',
      tampered: !!tamperAfterSigning,
      package: deliveredPackage.toString('utf8'),
      signature: signature.toString('hex'),
      digest: crypto.createHash('sha256').update(pkg).digest('hex')
    });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.post('/api/ota/verify', (req, res) => {
  try {
    const { packageText, signature } = req.body;
    const publicKey = crypto.createPublicKey(fs.readFileSync(path.join(OTA_DIR, 'oem_public.pem')));
    const pkgBuf = Buffer.from(packageText, 'utf8');
    const valid = crypto.verify('sha256', pkgBuf, { key: publicKey, dsaEncoding: 'der' }, Buffer.from(signature, 'hex'));
    res.json({ valid });
  } catch (e) {
    res.json({ valid: false, error: e.message });
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`CIA labs app listening on http://localhost:${PORT}`));
