const fs = require('fs');
const crypto = require('crypto');
const path = require('path');

// Global mock for nozzle.js evaluation
function createRecursiveProxy(name) {
  const fn = function() {};
  const proxy = new Proxy(fn, {
    get(target, prop, receiver) {
      if (prop === 'then') return undefined;
      if (prop === Symbol.toStringTag) return 'Proxy';
      if (prop === Symbol.toPrimitive) {
        return (hint) => {
          if (name === 'new window.Date' || name === 'window.Date()') {
            return Date.now();
          }
          if (hint === 'number') return 0;
          return '';
        };
      }
      if (prop === 'toString' || prop === 'valueOf') {
        return () => '';
      }
      const childName = `${name}.${String(prop)}`;
      return createRecursiveProxy(childName);
    },
    set(target, prop, value, receiver) {
      return true;
    },
    apply(target, thisArg, argumentsList) {
      if (name === 'window.Date') {
        return createRecursiveProxy('window.Date()');
      }
      return createRecursiveProxy(`${name}()`);
    },
    construct(target, argumentsList, newTarget) {
      if (name === 'window.Date') {
        return createRecursiveProxy('new window.Date');
      }
      return createRecursiveProxy(`new ${name}`);
    }
  });
  return proxy;
}

global.window = createRecursiveProxy('window');
global.document = createRecursiveProxy('document');
global.navigator = createRecursiveProxy('navigator');
global.self = global.window;

// Find and evaluate nozzle.js
const nozzlePaths = [
  'nozzle.js',
  path.join(__dirname, 'nozzle.js'),
  '/home/user/hotaudio-downloader/nozzle.js'
];
let nozzleLoaded = false;
for (const p of nozzlePaths) {
  if (fs.existsSync(p)) {
    try {
      const code = fs.readFileSync(p, 'utf8');
      eval(code);
      nozzleLoaded = true;
      break;
    } catch (e) {
      // ignore and try next
    }
  }
}
if (!nozzleLoaded) {
  console.error(JSON.stringify({ error: "Could not load nozzle.js" }));
  process.exit(1);
}

// Helper: read uint32 little-endian
function readUint32(buf, offset) {
  return buf[offset] + (buf[offset+1] << 8) + (buf[offset+2] << 16) + (buf[offset+3] << 24);
}

// Helper: Key Tree Derivation
function deriveKey(e, keysMap) {
  const t = Math.ceil(Math.log2(e));
  let i = -1;
  let s = null;
  for (let a = 0; a <= t; a++) {
    const prefix = e >> (t - a);
    if (keysMap[prefix]) {
      i = a;
      s = keysMap[prefix];
      break;
    }
  }
  if (s === null) {
    throw new Error("no applicable key available for segment " + e);
  }
  for (let a = i + 1; a <= t; a++) {
    const nodeId = e >> (t - a);
    s = crypto.createHash('sha256')
      .update(s)
      .update(Buffer.from([nodeId & 255]))
      .digest();
  }
  return s;
}

// CLI commands handler
const command = process.argv[2];

if (command === 'decrypt_state') {
  // Command: decrypt_state <stateB64>
  const stateB64 = process.argv[3];
  try {
    const localF = Buffer.from(stateB64, 'base64');
    const stateKey = localF.subarray(localF.length - 32);
    const stateCiphertext = localF.subarray(0, localF.length - 32);
    const stateNonce = Buffer.alloc(12, 0);

    const stateTag = stateCiphertext.subarray(stateCiphertext.length - 16);
    const stateEncryptedPayload = stateCiphertext.subarray(0, stateCiphertext.length - 16);

    const stateDecipher = crypto.createDecipheriv('chacha20-poly1305', stateKey, stateNonce, { authTagLength: 16 });
    stateDecipher.setAuthTag(stateTag);
    let stateDecrypted = stateDecipher.update(stateEncryptedPayload);
    stateDecrypted = Buffer.concat([stateDecrypted, stateDecipher.final()]);
    console.log(stateDecrypted.toString('utf8'));
  } catch (err) {
    console.error(JSON.stringify({ error: "Failed to decrypt state: " + err.message }));
    process.exit(1);
  }
} else if (command === 'get_listen_payload') {
  // Command: get_listen_payload <stateJson> <trackId>
  const state = JSON.parse(process.argv[3]);
  const tid = parseInt(process.argv[4]);
  try {
    const track = state.tracks[tid];
    if (!track) {
      throw new Error(`Track ${tid} not found in state`);
    }
    const pid = state.pid;
    const tick = state.tick;
    const trackKey = track.key;
    const serverPublicKeyHex = state.key;

    const localGObj = {
      tid: tid,
      pid: pid,
      key: trackKey,
      tick: tick,
      first: -1
    };
    const localGStr = JSON.stringify(localGObj);

    // Signature using nozzle's VM
    const signature = Dt(localGStr);

    // Ephemeral Client ECDH Key Pair
    const clientKeyPair = crypto.generateKeyPairSync('x25519');
    const clientPrivateKey = clientKeyPair.privateKey;
    const clientPublicKey = clientKeyPair.publicKey;
    const clientPublicKeyBytes = clientPublicKey.export({ format: 'der', type: 'spki' }).subarray(12);
    const clientPublicKeyHex = clientPublicKeyBytes.toString('hex');

    // Shared Secret
    const serverPublicKeyBytes = Buffer.from(serverPublicKeyHex, 'hex');
    const spkiHeader = Buffer.from('302a300506032b656e032100', 'hex');
    const serverPublicKeyDer = Buffer.concat([spkiHeader, serverPublicKeyBytes]);
    const serverPublicKey = crypto.createPublicKey({
      key: serverPublicKeyDer,
      format: 'der',
      type: 'spki'
    });
    const sharedSecret = crypto.diffieHellman({
      privateKey: clientPrivateKey,
      publicKey: serverPublicKey
    });

    // Keys
    const localEe = crypto.createHash('sha256').update(sharedSecret).digest();
    const localNonce = crypto.createHash('sha256').update(signature).digest().subarray(0, 12);

    // Encrypt payload
    const cipher = crypto.createCipheriv('chacha20-poly1305', localEe, localNonce, { authTagLength: 16 });
    let encryptedG = cipher.update(localGStr);
    encryptedG = Buffer.concat([encryptedG, cipher.final()]);
    const tagG = cipher.getAuthTag();
    const finalBody = Buffer.concat([encryptedG, tagG]);

    console.log(JSON.stringify({
      signature: signature,
      clientPublicKeyHex: clientPublicKeyHex,
      localEeHex: localEe.toString('hex'),
      localNonceHex: localNonce.toString('hex'),
      encryptedBodyB64: finalBody.toString('base64'),
      clientPrivateKeyDerB64: clientPrivateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64')
    }));
  } catch (err) {
    console.error(JSON.stringify({ error: "Failed to generate listen payload: " + err.message }));
    process.exit(1);
  }
} else if (command === 'decrypt_listen_response') {
  // Command: decrypt_listen_response <encryptedResB64> <localEeHex> <localNonceHex>
  const encryptedResB64 = process.argv[3];
  const localEe = Buffer.from(process.argv[4], 'hex');
  const localNonce = Buffer.from(process.argv[5], 'hex');
  try {
    const y = Buffer.from(encryptedResB64, 'base64');
    localNonce[0]++; // Increment nonce
    const resTag = y.subarray(y.length - 16);
    const resCiphertext = y.subarray(0, y.length - 16);

    const decipher = crypto.createDecipheriv('chacha20-poly1305', localEe, localNonce, { authTagLength: 16 });
    decipher.setAuthTag(resTag);
    let decrypted = decipher.update(resCiphertext);
    decrypted = Buffer.concat([decrypted, decipher.final()]);
    console.log(decrypted.toString('utf8'));
  } catch (err) {
    console.error(JSON.stringify({ error: "Failed to decrypt listen response: " + err.message }));
    process.exit(1);
  }
} else if (command === 'decrypt_file') {
  // Command: decrypt_file <haxFilePath> <keysJson> <outFilePath>
  const haxFilePath = process.argv[3];
  const keysObj = JSON.parse(process.argv[4]);
  const outFilePath = process.argv[5];
  try {
    const haxBuf = fs.readFileSync(haxFilePath);
    const fileLength = readUint32(haxBuf, 4);
    const headerLength = readUint32(haxBuf, 8);
    const extraLength = readUint32(haxBuf, 12);

    // Parse metadata
    const metaBytes = haxBuf.subarray(16, headerLength);
    const meta = Be.decode(new Uint8Array(metaBytes));

    const segmentCount = meta.segmentCount;
    const segments = [];
    for (let a = 0; a < segmentCount; a++) {
      segments.push({
        off: readUint32(meta.segments, 8 * a),
        pts: readUint32(meta.segments, 8 * a + 4)
      });
    }
    segments.push({ off: fileLength, pts: meta.durationMs });

    // Parse key map (convert keysObj hex values to Buffers)
    const keysMap = {};
    for (const [k, v] of Object.entries(keysObj)) {
      keysMap[parseInt(k)] = Buffer.from(v, 'hex');
    }

    // Write stream
    const outStream = fs.createWriteStream(outFilePath);

    const baseS = 1 + (1 << (Math.ceil(Math.log2(segments.length)) + 1));

    for (let e = 0; e < segmentCount; e++) {
      const bounds = [segments[e].off, segments[e+1].off];
      const segmentCiphertext = haxBuf.subarray(bounds[0], bounds[1]);

      const key = deriveKey(baseS + e, keysMap);
      const nonce = Buffer.alloc(12, 0);

      const tag = segmentCiphertext.subarray(segmentCiphertext.length - 16);
      const payload = segmentCiphertext.subarray(0, segmentCiphertext.length - 16);

      const decipher = crypto.createDecipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
      decipher.setAuthTag(tag);
      let decrypted = decipher.update(payload);
      decrypted = Buffer.concat([decrypted, decipher.final()]);

      // Write to file
      outStream.write(decrypted);
    }
    outStream.end();
    console.log(JSON.stringify({ success: true, count: segmentCount }));
  } catch (err) {
    console.error(JSON.stringify({ error: "Failed to decrypt hax file: " + err.message }));
    process.exit(1);
  }
}
