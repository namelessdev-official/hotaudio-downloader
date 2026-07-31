# HotAudio .hax Decrypter & Downloader

A lightweight, extremely robust Python and Node.js tool to download and decrypt `.hax` files sourced from HotAudio. It outputs fully playable `.m4a` files.

## Features

- **No external Python dependencies**: Runs entirely using Python's standard library (no `pip install` required!).
- **Dynamic Decryption**: Automatically extracts the encrypted state metadata (`__ha_state`) from the page, decrypts it, generates the needed client-side signatures using HotAudio's exact virtual machine, and performs the X25519 ECDH key exchange to retrieve decryption keys from the API.
- **Support for Online & Offline Modes**:
  - **Online Mode**: Automatically fetches keys, downloads the encrypted `.hax` file with a beautifully animated progress bar, and decrypts it on the fly.
  - **Offline Mode**: Decrypts already downloaded local `.hax` files offline using saved segment keys.

---

## Requirements

1. **Python 3.x**
2. **Node.js** (required to run cryptographic helpers and execute the signature VM securely)

---

## How to Use

### 1. Download and Decrypt (Online Mode)

Pass either a local HTML file containing the HotAudio post page (e.g. `index.clean.html`), or the direct HotAudio post URL.

```bash
# Download and decrypt using a local HTML file
python3 hotaudio_downloader.py index.clean.html

# Download and decrypt using a live HotAudio URL
python3 hotaudio_downloader.py https://hotaudio.com/p/18084
```

This will automatically:
1. Parse the page and extract `__ha_state`.
2. Decrypt the metadata.
3. Authenticate with the HotAudio API using a secure signature and ephemeral client key.
4. Retrieve the `.hax` file download URL and tree-structured segment keys.
5. Download the `.hax` file.
6. Decrypt the segments using ChaCha20-Poly1305 and save the result as an `.m4a` file.

### 2. Save Decryption Keys

If you want to fetch and save the decryption keys for later offline use without having to re-authenticate online, use the `--save-keys` option:

```bash
python3 hotaudio_downloader.py index.clean.html --save-keys keys.json
```

### 3. Decrypt Offline (Offline Mode)

If you have already downloaded the `.hax` file and have the segment keys saved locally:

```bash
python3 hotaudio_downloader.py index.clean.html --hax audio.hax --keys keys.json
```

---

## Technical Details: How the Decryption Works

1. **Metadata Decryption**:
   The webpage contains `window.__ha_state`, a base64-encoded encrypted string. The last 32 bytes of this string is the key, and the rest is the ciphertext. It is decrypted using **ChaCha20-Poly1305** with an all-zero 12-byte nonce to yield track metadata (Track ID, Post ID, track key, tick, and server public key).

2. **API Request signing (X-Signature)**:
   The server expects requests to `/api/v1/audio/listen` to be signed. This signature is generated using a custom virtual machine (VM) in `nozzle.js` that evaluates the request body combined with environment checks (such as date and browser capability checks) to produce a 24-character hex signature prefixed by `9:<hex timestamp>`.

3. **Key Exchange (X25519 ECDH)**:
   The client generates an ephemeral **X25519** public/private key pair. It computes a shared secret with the server's static public key, hashes it using **SHA256** to yield the request/response key (`Ee`), and sends the client public key to the server in the `X-Key` header.

4. **Payload Encryption**:
   The request and response bodies are encrypted using **ChaCha20-Poly1305** using key `Ee` and a nonce `k = SHA256(signature).slice(0, 12)`.

5. **Key Tree Derivation**:
   To prevent overhead, HotAudio uses a hierarchical key tree derivation. For each segment $e$, the base index is calculated, and the closest ancestor key is found. The segment key is derived by recursively hashing down to the segment node with **SHA256** appending the parent node IDs.

6. **Segment Decryption**:
   Each segment's encrypted bytes are extracted from the `.hax` file based on the offsets in the bencoded header metadata, and decrypted with **ChaCha20-Poly1305** with an all-zero 12-byte nonce to yield standard MP4 audio fragments. Simply concatenating these fragments produces the final `.m4a` file.
