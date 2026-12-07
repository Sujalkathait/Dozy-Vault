'use strict';

/**
 * Portable Web Crypto utilities (Node.js 18+ and Cloudflare Workers).
 * Uses only globalThis.crypto.subtle, TextEncoder/TextDecoder, and Uint8Array.
 */

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const PBKDF2_ITERATIONS = 100000;
const SALT_BYTES = 16;
const IV_BYTES = 12;
const KEY_BYTES = 32;

function getSubtle() {
    if (!globalThis.crypto || !globalThis.crypto.subtle) {
        throw new Error('Web Crypto API is unavailable in this runtime.');
    }
    return globalThis.crypto;
}

function randomBytes(length) {
    const bytes = new Uint8Array(length);
    getSubtle().getRandomValues(bytes);
    return bytes;
}

function toBase64Url(bytes) {
    let binary = '';
    const chunkSize = 0x8000;
    for (let i = 0; i < bytes.length; i += chunkSize) {
        binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
    }
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function fromBase64Url(str) {
    if (typeof str !== 'string' || !/^[A-Za-z0-9_-]*$/.test(str)) {
        throw new Error('Invalid base64url input.');
    }
    const padLen = (4 - (str.length % 4)) % 4;
    const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(padLen);
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
}

function constantTimeEqual(a, b) {
    if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length) {
        return false;
    }
    let diff = 0;
    for (let i = 0; i < a.length; i++) {
        diff |= a[i] ^ b[i];
    }
    return diff === 0;
}

async function derivePbkdf2Bits(password, saltBytes, iterations = PBKDF2_ITERATIONS) {
    const { subtle } = getSubtle();
    const keyMaterial = await subtle.importKey(
        'raw',
        encoder.encode(password),
        'PBKDF2',
        false,
        ['deriveBits']
    );
    const bits = await subtle.deriveBits(
        {
            name: 'PBKDF2',
            salt: saltBytes,
            iterations,
            hash: 'SHA-256',
        },
        keyMaterial,
        256
    );
    return new Uint8Array(bits);
}

async function hashMasterPassword(password, existingSaltB64 = null) {
    const saltBytes = existingSaltB64 ? fromBase64Url(existingSaltB64) : randomBytes(SALT_BYTES);
    const hashBytes = await derivePbkdf2Bits(password, saltBytes, PBKDF2_ITERATIONS);
    return {
        salt: toBase64Url(saltBytes),
        hash: toBase64Url(hashBytes),
    };
}

async function verifyMasterPassword(password, saltB64, expectedHashB64) {
    if (!password || !saltB64 || !expectedHashB64) return false;
    try {
        const { hash } = await hashMasterPassword(password, saltB64);
        return constantTimeEqual(fromBase64Url(hash), fromBase64Url(expectedHashB64));
    } catch {
        return false;
    }
}

async function deriveVaultKek(masterPassword, vaultSaltB64) {
    const saltBytes = fromBase64Url(vaultSaltB64);
    return derivePbkdf2Bits(masterPassword, saltBytes, PBKDF2_ITERATIONS);
}

async function importAesGcmKey(rawKeyBytes, usages) {
    const { subtle } = getSubtle();
    return subtle.importKey('raw', rawKeyBytes, { name: 'AES-GCM' }, false, usages);
}

async function deriveDomainKey(secret, domainLabel) {
    const { subtle } = getSubtle();
    const digest = await subtle.digest(
        'SHA-256',
        encoder.encode(`${domainLabel}:${secret}`)
    );
    return new Uint8Array(digest);
}

/**
 * Encrypts UTF-8 plaintext or raw bytes with AES-256-GCM.
 * Returns versioned compact string "v1:<iv_b64url>:<ct_b64url>".
 */
async function encryptBytes(rawKeyBytes, plainBytes, aadText = '') {
    const { subtle } = getSubtle();
    const iv = randomBytes(IV_BYTES);
    const key = await importAesGcmKey(rawKeyBytes, ['encrypt']);
    const params = { name: 'AES-GCM', iv };
    if (aadText) {
        params.additionalData = encoder.encode(aadText);
    }
    const cipherBuf = await subtle.encrypt(params, key, plainBytes);
    return `v1:${toBase64Url(iv)}:${toBase64Url(new Uint8Array(cipherBuf))}`;
}

async function decryptBytes(rawKeyBytes, payload, aadText = '') {
    if (typeof payload !== 'string') {
        throw new Error('Invalid encrypted payload.');
    }
    const parts = payload.split(':');
    if (parts.length !== 3 || parts[0] !== 'v1') {
        throw new Error('Unsupported encrypted payload version.');
    }
    const iv = fromBase64Url(parts[1]);
    const cipherBytes = fromBase64Url(parts[2]);
    const { subtle } = getSubtle();
    const key = await importAesGcmKey(rawKeyBytes, ['decrypt']);
    const params = { name: 'AES-GCM', iv };
    if (aadText) {
        params.additionalData = encoder.encode(aadText);
    }
    const plainBuf = await subtle.decrypt(params, key, cipherBytes);
    return new Uint8Array(plainBuf);
}

async function encryptText(rawKeyBytes, plaintext, aadText = '') {
    return encryptBytes(rawKeyBytes, encoder.encode(String(plaintext)), aadText);
}

async function decryptText(rawKeyBytes, payload, aadText = '') {
    const plainBytes = await decryptBytes(rawKeyBytes, payload, aadText);
    return decoder.decode(plainBytes);
}

async function wrapExistingVaultKey(masterPassword, dekBytes, userId) {
    const vaultSaltBytes = randomBytes(SALT_BYTES);
    const vaultSalt = toBase64Url(vaultSaltBytes);
    const kekBytes = await deriveVaultKek(masterPassword, vaultSalt);
    const encryptedVaultKey = await encryptBytes(
        kekBytes,
        dekBytes,
        `vault-key:${userId}`
    );
    return {
        vaultSalt,
        encryptedVaultKey,
    };
}

async function createUserKeyBundle(masterPassword, userId) {
    const dekBytes = randomBytes(KEY_BYTES);
    const { vaultSalt, encryptedVaultKey } = await wrapExistingVaultKey(
        masterPassword,
        dekBytes,
        userId
    );
    return {
        dekBytes,
        vaultSalt,
        encryptedVaultKey,
    };
}

async function unwrapUserVaultKey(masterPassword, vaultSalt, encryptedVaultKey, userId) {
    const kekBytes = await deriveVaultKek(masterPassword, vaultSalt);
    return decryptBytes(kekBytes, encryptedVaultKey, `vault-key:${userId}`);
}

async function sealVaultKeyForJwt(dekBytes, jwtSecret, userId, jti) {
    const wrapKey = await deriveDomainKey(jwtSecret, 'jwt-vault-wrap-v1');
    return encryptBytes(wrapKey, dekBytes, `jwt-vk:${userId}:${jti}`);
}

async function unsealVaultKeyFromJwt(sealedVk, jwtSecret, userId, jti) {
    const wrapKey = await deriveDomainKey(jwtSecret, 'jwt-vault-wrap-v1');
    return decryptBytes(wrapKey, sealedVk, `jwt-vk:${userId}:${jti}`);
}

async function importHmacKey(secret, usages) {
    const { subtle } = getSubtle();
    return subtle.importKey(
        'raw',
        encoder.encode(secret),
        { name: 'HMAC', hash: 'SHA-256' },
        false,
        usages
    );
}

async function signJwt(payload, secret, ttlSeconds = 86400) {
    if (!secret || secret.length < 16) {
        throw new Error('JWT_SECRET must be at least 16 characters.');
    }
    const now = Math.floor(Date.now() / 1000);
    const fullPayload = {
        ...payload,
        jti: payload.jti || toBase64Url(randomBytes(16)),
        iat: now,
        exp: now + ttlSeconds,
    };
    const headerB64 = toBase64Url(encoder.encode(JSON.stringify({ alg: 'HS256', typ: 'JWT' })));
    const payloadB64 = toBase64Url(encoder.encode(JSON.stringify(fullPayload)));
    const signingInput = `${headerB64}.${payloadB64}`;

    const { subtle } = getSubtle();
    const hmacKey = await importHmacKey(secret, ['sign']);
    const sigBuf = await subtle.sign('HMAC', hmacKey, encoder.encode(signingInput));
    const sigB64 = toBase64Url(new Uint8Array(sigBuf));
    return `${signingInput}.${sigB64}`;
}

async function verifyJwt(token, secret) {
    if (!token || typeof token !== 'string' || !secret) {
        return null;
    }
    const parts = token.split('.');
    if (parts.length !== 3) return null;

    const [headerB64, payloadB64, sigB64] = parts;
    let header;
    let payload;
    try {
        header = JSON.parse(decoder.decode(fromBase64Url(headerB64)));
        payload = JSON.parse(decoder.decode(fromBase64Url(payloadB64)));
    } catch {
        return null;
    }

    if (!header || header.alg !== 'HS256' || header.typ !== 'JWT') {
        return null;
    }

    try {
        const { subtle } = getSubtle();
        const hmacKey = await importHmacKey(secret, ['verify']);
        const sigBytes = fromBase64Url(sigB64);
        const valid = await subtle.verify(
            'HMAC',
            hmacKey,
            sigBytes,
            encoder.encode(`${headerB64}.${payloadB64}`)
        );
        if (!valid) return null;
    } catch {
        return null;
    }

    const now = Math.floor(Date.now() / 1000);
    if (typeof payload.exp !== 'number' || payload.exp <= now) {
        return null;
    }
    if (!payload.sub) {
        return null;
    }
    return payload;
}

async function createScopedToken(secret, purpose, ttlSeconds = 600) {
    return signJwt({ sub: purpose, scope: purpose }, secret, ttlSeconds);
}

async function verifyScopedToken(token, secret, expectedPurpose) {
    const payload = await verifyJwt(token, secret);
    if (!payload || payload.scope !== expectedPurpose || payload.sub !== expectedPurpose) {
        return false;
    }
    return true;
}

async function computeCsrfToken(secret, sessionId) {
    const { subtle } = getSubtle();
    const key = await importHmacKey(secret, ['sign']);
    const sig = await subtle.sign('HMAC', key, encoder.encode(`csrf-v1:${sessionId}`));
    return toBase64Url(new Uint8Array(sig));
}

async function verifyCsrfToken(secret, sessionId, candidateToken) {
    if (!candidateToken || typeof candidateToken !== 'string' || !sessionId) {
        return false;
    }
    try {
        const expected = await computeCsrfToken(secret, sessionId);
        return constantTimeEqual(fromBase64Url(expected), fromBase64Url(candidateToken));
    } catch {
        return false;
    }
}

module.exports = {
    PBKDF2_ITERATIONS,
    randomBytes,
    toBase64Url,
    fromBase64Url,
    constantTimeEqual,
    hashMasterPassword,
    verifyMasterPassword,
    createUserKeyBundle,
    wrapExistingVaultKey,
    unwrapUserVaultKey,
    sealVaultKeyForJwt,
    unsealVaultKeyFromJwt,
    encryptText,
    decryptText,
    signJwt,
    verifyJwt,
    createScopedToken,
    verifyScopedToken,
    computeCsrfToken,
    verifyCsrfToken,
};
