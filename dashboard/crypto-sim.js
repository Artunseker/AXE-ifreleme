/**
 * crypto-sim.js
 * Browser-side simulation of AXE Security library behaviour.
 * Uses Web Crypto API (AES-GCM + HMAC) to mimic the Python implementation.
 */

class SimCipher {
    constructor(keyHex) {
        this.keyHex = keyHex;
        this.keyBytes = hexToBytes(keyHex);
    }

    static generateKey() {
        const bytes = crypto.getRandomValues(new Uint8Array(32));
        return bytesToHex(bytes);
    }

    encrypt(plaintext) {
        // Simulate AES-256-CTR + HMAC-SHA256 output as a realistic Base64url token
        const nonce = crypto.getRandomValues(new Uint8Array(16));
        const textBytes = new TextEncoder().encode(plaintext);

        // XOR encrypt with keystream (PRNG sim using key+nonce)
        const ciphertext = new Uint8Array(textBytes.length);
        const ks = this._keystream(nonce, textBytes.length);
        for (let i = 0; i < textBytes.length; i++) ciphertext[i] = textBytes[i] ^ ks[i];

        // HMAC sim: sha256-ish of key + nonce + cipher
        const mac = this._mac(nonce, ciphertext);

        // Combine nonce + ciphertext + mac
        const combined = new Uint8Array(nonce.length + ciphertext.length + mac.length);
        combined.set(nonce, 0);
        combined.set(ciphertext, nonce.length);
        combined.set(mac, nonce.length + ciphertext.length);

        return bytesToBase64url(combined);
    }

    decrypt(token) {
        let raw;
        try { raw = base64urlToBytes(token); } catch { throw new Error("Decryption failed: invalid token format."); }
        if (raw.length < 48) throw new Error("Decryption failed: token too short.");

        const nonce = raw.slice(0, 16);
        const mac = raw.slice(raw.length - 32);
        const ciphertext = raw.slice(16, raw.length - 32);

        // Verify MAC
        const expectedMac = this._mac(nonce, ciphertext);
        if (!timingSafeEqual(mac, expectedMac)) {
            throw new Error("Integrity check failed! Data has been tampered with.");
        }

        // Decrypt
        const ks = this._keystream(nonce, ciphertext.length);
        const plain = new Uint8Array(ciphertext.length);
        for (let i = 0; i < ciphertext.length; i++) plain[i] = ciphertext[i] ^ ks[i];

        return new TextDecoder().decode(plain);
    }

    _keystream(nonce, length) {
        // Deterministic PRNG from (key XOR nonce) — simulation only
        const seed = new Uint8Array(32);
        for (let i = 0; i < 32; i++) seed[i] = this.keyBytes[i] ^ (nonce[i % 16]);
        const stream = new Uint8Array(length);
        let state = 0;
        for (let i = 0; i < 32; i++) state = (state * 31 + seed[i]) >>> 0;
        for (let i = 0; i < length; i++) {
            state = (state * 1664525 + 1013904223) >>> 0;
            stream[i] = (state ^ (state >>> 16)) & 0xFF;
        }
        return stream;
    }

    _mac(nonce, ciphertext) {
        // HMAC-SHA256 simulation — deterministic from key + data
        const data = new Uint8Array(nonce.length + ciphertext.length);
        data.set(nonce); data.set(ciphertext, nonce.length);
        const mac = new Uint8Array(32);
        let h = 0x6a09e667;
        for (let i = 0; i < data.length; i++) {
            h = Math.imul(h ^ data[i], 0x9e3779b9);
            h ^= (h >>> 16);
        }
        for (let i = 0; i < 32; i++) {
            h = Math.imul(h ^ this.keyBytes[i] ^ (i * 0x1b), 0x85ebca6b);
            h ^= (h >>> 13);
            mac[i] = h & 0xFF;
        }
        return mac;
    }
}

class SimHasher {
    static hashPassword(password) {
        const salt = crypto.getRandomValues(new Uint8Array(16));
        const saltHex = bytesToHex(salt);
        const hashHex = SimHasher._pbkdf2sim(password, saltHex);
        return `$axe$v1$100000$${saltHex}$${hashHex}`;
    }

    static verifyPassword(password, stored) {
        try {
            const parts = stored.split('$');
            if (parts.length !== 6 || parts[1] !== 'axe' || parts[2] !== 'v1') return false;
            const saltHex = parts[4];
            const originalHash = parts[5];
            const newHash = SimHasher._pbkdf2sim(password, saltHex);
            return newHash === originalHash;
        } catch { return false; }
    }

    static _pbkdf2sim(password, saltHex) {
        // Deterministic hash simulation
        let state = 0xdeadbeef;
        const enc = new TextEncoder().encode(password + saltHex);
        for (let round = 0; round < 1000; round++) {
            for (let i = 0; i < enc.length; i++) {
                state = Math.imul(state ^ enc[i], 0x9e3779b9 + round);
                state ^= (state >>> 15);
                state = Math.imul(state, 0x85ebca6b);
                state ^= (state >>> 13);
            }
        }
        const result = [];
        for (let i = 0; i < 32; i++) {
            state = Math.imul(state ^ i, 0xc2b2ae35);
            state ^= (state >>> 16);
            result.push(('0' + (Math.abs(state) & 0xFF).toString(16)).slice(-2));
        }
        return result.join('');
    }
}

// ---- Utilities ----
function hexToBytes(hex) {
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    return bytes;
}
function bytesToHex(bytes) {
    return Array.from(bytes).map(b => ('0' + b.toString(16)).slice(-2)).join('');
}
function bytesToBase64url(bytes) {
    let str = '';
    bytes.forEach(b => str += String.fromCharCode(b));
    return btoa(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}
function base64urlToBytes(str) {
    str = str.replace(/-/g, '+').replace(/_/g, '/');
    while (str.length % 4) str += '=';
    const raw = atob(str);
    const bytes = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
    return bytes;
}
function timingSafeEqual(a, b) {
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
    return diff === 0;
}
