'use strict';

const CATEGORIES = ['Login', 'Work', 'Finance', 'Developer', 'Personal', 'Other'];

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const BLOCKED_SCHEMES_RE = /^(javascript|data|vbscript|file|blob|about|mailto|tel):/i;

function normalizeEmail(raw) {
    const email = String(raw || '').trim().toLowerCase();
    if (!email || email.length > 254 || !EMAIL_RE.test(email)) {
        return null;
    }
    return email;
}

function validateName(raw) {
    const name = String(raw || '').trim();
    if (!name || name.length > 80) {
        return null;
    }
    return name;
}

function validateMasterPassword(raw, { minLength = 8 } = {}) {
    if (typeof raw !== 'string') return { valid: false, error: 'Master password is required.' };
    if (raw.length < minLength) {
        return {
            valid: false,
            error: `Master password must be at least ${minLength} characters.`,
        };
    }
    if (raw.length > 256) {
        return {
            valid: false,
            error: 'Master password must not exceed 256 characters.',
        };
    }
    return { valid: true, value: raw };
}

function normalizeAndValidateUrl(raw) {
    const trimmed = String(raw || '').trim();
    if (!trimmed) {
        return { valid: true, url: null, host: null, protocol: null };
    }
    if (trimmed.length > 2048) {
        return { valid: false, error: 'Saved link cannot exceed 2048 characters.' };
    }
    if (BLOCKED_SCHEMES_RE.test(trimmed) || /[\u0000-\u001F\s]/.test(trimmed)) {
        return { valid: false, error: 'Only safe http:// or https:// links are allowed.' };
    }

    const candidate = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
    try {
        const parsed = new URL(candidate);
        if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
            return { valid: false, error: 'Only http:// and https:// links are allowed.' };
        }
        if (!parsed.hostname || parsed.hostname.length > 253) {
            return { valid: false, error: 'Enter a valid website domain or URL.' };
        }
        if (
            parsed.hostname.includes('..') ||
            (!parsed.hostname.includes('.') &&
                parsed.hostname !== 'localhost' &&
                !parsed.hostname.startsWith('['))
        ) {
            return { valid: false, error: 'Enter a valid domain (e.g. https://github.com/login).' };
        }
        return {
            valid: true,
            url: parsed.toString(),
            host: parsed.hostname,
            protocol: parsed.protocol.replace(':', '').toLowerCase(),
        };
    } catch {
        return { valid: false, error: 'Enter a valid website link (e.g. https://example.com).' };
    }
}

function normalizeCategory(raw) {
    const val = String(raw || '').trim();
    return CATEGORIES.includes(val) ? val : 'Login';
}

function maskUsername(username) {
    if (!username) return '';
    const str = String(username);
    const atIdx = str.indexOf('@');
    if (atIdx > 0) {
        const local = str.slice(0, atIdx);
        const domain = str.slice(atIdx);
        const visible = local.slice(0, Math.min(2, local.length));
        return `${visible}***${domain}`;
    }
    if (str.length <= 2) return '***';
    return `${str.slice(0, 2)}***`;
}

function parseCookies(cookieHeader) {
    const out = Object.create(null);
    if (!cookieHeader || typeof cookieHeader !== 'string') return out;
    const parts = cookieHeader.split(';');
    for (const part of parts) {
        const eqIdx = part.indexOf('=');
        if (eqIdx <= 0) continue;
        const name = part.slice(0, eqIdx).trim();
        const rawVal = part.slice(eqIdx + 1).trim();
        try {
            out[name] = decodeURIComponent(rawVal);
        } catch {
            out[name] = rawVal;
        }
    }
    return out;
}

function serializeCookie(name, value, options = {}) {
    const segments = [`${name}=${encodeURIComponent(value)}`];
    segments.push(`Path=${options.path || '/'}`);
    if (typeof options.maxAge === 'number') {
        segments.push(`Max-Age=${Math.floor(options.maxAge)}`);
    }
    if (options.httpOnly !== false) {
        segments.push('HttpOnly');
    }
    segments.push(`SameSite=${options.sameSite || 'Lax'}`);
    if (options.secure) {
        segments.push('Secure');
    }
    return segments.join('; ');
}

function getJwtSecret(envObj) {
    const raw = (envObj && envObj.JWT_SECRET ? String(envObj.JWT_SECRET) : '').trim();
    if (raw.length >= 16) return raw;
    const nodeEnv = (envObj && envObj.NODE_ENV ? String(envObj.NODE_ENV) : '').trim().toLowerCase();
    if (nodeEnv === 'production') {
        throw new Error('JWT_SECRET environment variable must be configured (at least 16 characters).');
    }
    throw new Error('JWT_SECRET is missing in .env / .dev.vars (generate one with at least 16 characters).');
}

module.exports = {
    CATEGORIES,
    normalizeEmail,
    validateName,
    validateMasterPassword,
    normalizeAndValidateUrl,
    normalizeCategory,
    maskUsername,
    parseCookies,
    serializeCookie,
    getJwtSecret,
};
