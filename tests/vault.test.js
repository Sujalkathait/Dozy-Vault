'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const path = require('node:path');
const express = require('express');
const { ObjectId } = require('mongodb');

const {
    hashMasterPassword,
    verifyMasterPassword,
    createUserKeyBundle,
    unwrapUserVaultKey,
    encryptText,
    decryptText,
    signJwt,
    verifyJwt,
    computeCsrfToken,
    verifyCsrfToken,
} = require('../lib/crypto');
const {
    normalizeEmail,
    normalizeAndValidateUrl,
    maskUsername,
    parseCookies,
} = require('../lib/validation');
const { handleRequest } = require('../lib/appHandler');

const TEST_JWT_SECRET = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

/**
 * Lightweight in-memory MongoDB-compatible collection mock for deterministic offline tests.
 */
function createMockDb() {
    const store = new Map();

    function getRows(name) {
        if (!store.has(name)) store.set(name, []);
        return store.get(name);
    }

    function matchesQuery(doc, query) {
        for (const [key, val] of Object.entries(query)) {
            const docVal = doc[key];
            if (val instanceof ObjectId && docVal instanceof ObjectId) {
                if (!val.equals(docVal)) return false;
            } else if (docVal !== val) {
                return false;
            }
        }
        return true;
    }

    return {
        _store: store,
        collection(name) {
            return {
                async createIndex() {
                    return 'ok';
                },
                async findOne(query) {
                    const rows = getRows(name);
                    return rows.find((d) => matchesQuery(d, query)) || null;
                },
                find(query = {}) {
                    const rows = getRows(name).filter((d) => matchesQuery(d, query));
                    return {
                        sort(spec) {
                            const entries = Object.entries(spec);
                            rows.sort((a, b) => {
                                for (const [field, dir] of entries) {
                                    const av = a[field] ? new Date(a[field]).getTime() : 0;
                                    const bv = b[field] ? new Date(b[field]).getTime() : 0;
                                    if (av !== bv) return dir < 0 ? bv - av : av - bv;
                                }
                                return 0;
                            });
                            return this;
                        },
                        async toArray() {
                            return rows.map((r) => ({ ...r }));
                        },
                    };
                },
                async insertOne(doc) {
                    const rows = getRows(name);
                    const clone = { ...doc, _id: doc._id || new ObjectId() };
                    rows.push(clone);
                    return { insertedId: clone._id };
                },
                async updateOne(query, update) {
                    const rows = getRows(name);
                    const idx = rows.findIndex((d) => matchesQuery(d, query));
                    if (idx === -1) return { matchedCount: 0, modifiedCount: 0 };
                    if (update.$set) {
                        rows[idx] = { ...rows[idx], ...update.$set };
                    }
                    return { matchedCount: 1, modifiedCount: 1 };
                },
                async deleteOne(query) {
                    const rows = getRows(name);
                    const idx = rows.findIndex((d) => matchesQuery(d, query));
                    if (idx === -1) return { deletedCount: 0 };
                    rows.splice(idx, 1);
                    return { deletedCount: 1 };
                },
                async deleteMany(query) {
                    const rows = getRows(name);
                    let deletedCount = 0;
                    for (let i = rows.length - 1; i >= 0; i--) {
                        if (matchesQuery(rows[i], query)) {
                            rows.splice(i, 1);
                            deletedCount += 1;
                        }
                    }
                    return { deletedCount };
                },
            };
        },
    };
}

async function invokeHandler(db, { method = 'GET', pathname = '/', headers = {}, body = {} } = {}) {
    const lowerHeaders = {};
    for (const [k, v] of Object.entries(headers)) {
        lowerHeaders[k.toLowerCase()] = v;
    }

    let result = null;
    const ctx = {
        method,
        pathname,
        query: {},
        isHttps: false,
        env: { JWT_SECRET: TEST_JWT_SECRET, NODE_ENV: 'test' },
        getHeader(name) {
            return lowerHeaders[name.toLowerCase()] || '';
        },
        async getDb() {
            return db;
        },
        async readBody() {
            return body;
        },
        renderHtml(viewName, locals, status, resHeaders, cookies) {
            result = { type: 'html', viewName, locals, status, headers: resHeaders, cookies };
            return result;
        },
        redirect(location, status, resHeaders, cookies) {
            result = { type: 'redirect', location, status, headers: resHeaders, cookies };
            return result;
        },
        json(payload, status, resHeaders, cookies) {
            result = { type: 'json', payload, status, headers: resHeaders, cookies };
            return result;
        },
        text(bodyText, status, resHeaders, cookies) {
            result = { type: 'text', body: bodyText, status, headers: resHeaders, cookies };
            return result;
        },
    };
    await handleRequest(ctx);
    return result;
}

function extractCookieToken(cookies) {
    assert.ok(Array.isArray(cookies) && cookies.length > 0, 'Expected Set-Cookie header');
    const first = cookies[0];
    const match = first.match(/vault_token=([^;]+)/);
    assert.ok(match, 'Expected vault_token cookie');
    return decodeURIComponent(match[1]);
}

test('crypto: PBKDF2 hashing, DEK wrapping, AES-256-GCM AAD binding, and HS256 JWT', async () => {
    const { salt, hash } = await hashMasterPassword('CorrectHorseBattery99!');
    assert.equal(await verifyMasterPassword('CorrectHorseBattery99!', salt, hash), true);
    assert.equal(await verifyMasterPassword('WrongPassword', salt, hash), false);

    const bundle = await createUserKeyBundle('MasterKey!2026', 'user-1');
    const unwrapped = await unwrapUserVaultKey(
        'MasterKey!2026',
        bundle.vaultSalt,
        bundle.encryptedVaultKey,
        'user-1'
    );
    assert.equal(unwrapped.length, 32);

    await assert.rejects(() =>
        unwrapUserVaultKey('WrongMasterKey', bundle.vaultSalt, bundle.encryptedVaultKey, 'user-1')
    );

    const cipher = await encryptText(unwrapped, 'super-secret-pw', 'user-1:password');
    assert.ok(cipher.startsWith('v1:'));
    assert.ok(!cipher.includes('super-secret-pw'));
    assert.equal(await decryptText(unwrapped, cipher, 'user-1:password'), 'super-secret-pw');

    // AAD mismatch prevents swapping encrypted fields or users
    await assert.rejects(() => decryptText(unwrapped, cipher, 'user-1:link'));
    await assert.rejects(() => decryptText(unwrapped, cipher, 'user-2:password'));

    // JWT sign / verify / alg=none rejection / expiry check
    const jwt = await signJwt({ sub: 'u1', email: 'a@b.com', locked: false }, TEST_JWT_SECRET, 60);
    const decoded = await verifyJwt(jwt, TEST_JWT_SECRET);
    assert.equal(decoded.sub, 'u1');

    const tampered = jwt.slice(0, -4) + 'AAAA';
    assert.equal(await verifyJwt(tampered, TEST_JWT_SECRET), null);

    const noneHeader = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
    const payloadPart = jwt.split('.')[1];
    assert.equal(await verifyJwt(`${noneHeader}.${payloadPart}.`, TEST_JWT_SECRET), null);

    const expired = await signJwt({ sub: 'u1' }, TEST_JWT_SECRET, -10);
    assert.equal(await verifyJwt(expired, TEST_JWT_SECRET), null);

    const csrf = await computeCsrfToken(TEST_JWT_SECRET, decoded.jti);
    assert.equal(await verifyCsrfToken(TEST_JWT_SECRET, decoded.jti, csrf), true);
    assert.equal(await verifyCsrfToken(TEST_JWT_SECRET, decoded.jti, 'bad-token'), false);
});

test('validation: URL safety locks out XSS schemes and normalizes domains', () => {
    assert.equal(normalizeEmail('  Alice@Example.COM '), 'alice@example.com');
    assert.equal(normalizeEmail('not-an-email'), null);

    const okHttps = normalizeAndValidateUrl('https://github.com/login?next=/dashboard');
    assert.equal(okHttps.valid, true);
    assert.equal(okHttps.host, 'github.com');
    assert.equal(okHttps.protocol, 'https');

    const normalized = normalizeAndValidateUrl('github.com/settings');
    assert.equal(normalized.valid, true);
    assert.equal(normalized.url, 'https://github.com/settings');

    for (const unsafe of [
        'javascript:alert(1)',
        'data:text/html,<script>alert(1)</script>',
        'vbscript:msgbox(1)',
        'file:///etc/passwd',
    ]) {
        const res = normalizeAndValidateUrl(unsafe);
        assert.equal(res.valid, false, `Expected ${unsafe} to be rejected`);
    }

    assert.equal(maskUsername('sujal@example.com'), 'su***@example.com');
    assert.equal(maskUsername('ab'), '***');
});

test('API lifecycle: JWT auth, DB encryption at rest, locked links, and IDOR isolation', async () => {
    const db = createMockDb();

    // 1. Register user A
    const regA = await invokeHandler(db, {
        method: 'POST',
        pathname: '/api/auth/register',
        body: { name: 'Alice', email: 'alice@example.com', masterPassword: 'AliceMasterPassword!1' },
    });
    assert.equal(regA.status, 201);
    assert.ok(regA.payload.token);
    const tokenA = regA.payload.token;

    // Ensure DB user record never contains plaintext master password
    const storedUsers = db._store.get('users');
    assert.equal(storedUsers.length, 1);
    assert.equal(JSON.stringify(storedUsers[0]).includes('AliceMasterPassword!1'), false);

    // 2. Login user A
    const loginA = await invokeHandler(db, {
        method: 'POST',
        pathname: '/api/auth/login',
        body: { email: 'alice@example.com', masterPassword: 'AliceMasterPassword!1' },
    });
    assert.equal(loginA.status, 200);
    assert.ok(loginA.payload.token);

    const badLogin = await invokeHandler(db, {
        method: 'POST',
        pathname: '/api/auth/login',
        body: { email: 'alice@example.com', masterPassword: 'WrongPassword' },
    });
    assert.equal(badLogin.status, 401);

    // 3. Reject dangerous URLs on save
    const badLinkRes = await invokeHandler(db, {
        method: 'POST',
        pathname: '/api/vault',
        headers: { authorization: `Bearer ${tokenA}` },
        body: {
            title: 'XSS Attempt',
            username: 'alice',
            password: 'SecretValue123!',
            link: 'javascript:alert(document.cookie)',
            isLocked: true,
        },
    });
    assert.equal(badLinkRes.status, 400);

    // 4. Create locked vault item with password + secret link
    const createRes = await invokeHandler(db, {
        method: 'POST',
        pathname: '/api/vault',
        headers: { authorization: `Bearer ${tokenA}` },
        body: {
            title: 'GitHub',
            username: 'alice@example.com',
            password: 'GitHubSuperSecretPassword!88',
            link: 'https://github.com/sessions/secret-invite?token=abc999',
            notes: '2FA backup code: 1122-3344',
            category: 'Developer',
            isLocked: true,
        },
    });
    assert.equal(createRes.status, 201);
    const itemId = createRes.payload.id;

    // Verify DB record has ZERO plaintext secrets or links
    const rawDoc = db._store.get('vault_items')[0];
    const serializedRaw = JSON.stringify(rawDoc);
    assert.equal(serializedRaw.includes('GitHubSuperSecretPassword!88'), false);
    assert.equal(serializedRaw.includes('secret-invite'), false);
    assert.equal(serializedRaw.includes('abc999'), false);
    assert.equal(serializedRaw.includes('1122-3344'), false);
    assert.equal(serializedRaw.includes('alice@example.com'), false);
    assert.equal(serializedRaw.includes('GitHub'), false);

    // 5. List vault items: password, full link, and notes must remain hidden/locked
    const listRes = await invokeHandler(db, {
        method: 'GET',
        pathname: '/api/vault',
        headers: { authorization: `Bearer ${tokenA}` },
    });
    assert.equal(listRes.status, 200);
    assert.equal(listRes.payload.items.length, 1);
    const listed = listRes.payload.items[0];
    assert.equal(listed.title, 'GitHub');
    assert.equal(listed.usernameDisplay, 'al***@example.com');
    assert.equal(listed.linkDisplay, 'Locked link · github.com');
    assert.equal(listed.password, undefined);
    assert.equal(listed.link, undefined);
    assert.equal(listed.notesPreview, '');

    // 6. Reveal locked item: denied without masterPassword, denied with wrong masterPassword, allowed with correct masterPassword
    const revealNoPw = await invokeHandler(db, {
        method: 'POST',
        pathname: `/api/vault/${itemId}/reveal`,
        headers: { authorization: `Bearer ${tokenA}` },
        body: {},
    });
    assert.equal(revealNoPw.status, 403);
    assert.equal(revealNoPw.payload.requiresMasterPassword, true);

    const revealWrongPw = await invokeHandler(db, {
        method: 'POST',
        pathname: `/api/vault/${itemId}/reveal`,
        headers: { authorization: `Bearer ${tokenA}` },
        body: { masterPassword: 'WrongMasterPassword' },
    });
    assert.equal(revealWrongPw.status, 403);

    const revealOk = await invokeHandler(db, {
        method: 'POST',
        pathname: `/api/vault/${itemId}/reveal`,
        headers: { authorization: `Bearer ${tokenA}` },
        body: { masterPassword: 'AliceMasterPassword!1' },
    });
    assert.equal(revealOk.status, 200);
    assert.equal(revealOk.payload.password, 'GitHubSuperSecretPassword!88');
    assert.equal(revealOk.payload.link, 'https://github.com/sessions/secret-invite?token=abc999');
    assert.equal(revealOk.payload.notes, '2FA backup code: 1122-3344');

    // 7. Register user B and test IDOR protection
    const regB = await invokeHandler(db, {
        method: 'POST',
        pathname: '/api/auth/register',
        body: { name: 'Bob', email: 'bob@example.com', masterPassword: 'BobMasterPassword!2' },
    });
    const tokenB = regB.payload.token;

    const bobList = await invokeHandler(db, {
        method: 'GET',
        pathname: '/api/vault',
        headers: { authorization: `Bearer ${tokenB}` },
    });
    assert.equal(bobList.payload.items.length, 0);

    const bobReveal = await invokeHandler(db, {
        method: 'POST',
        pathname: `/api/vault/${itemId}/reveal`,
        headers: { authorization: `Bearer ${tokenB}` },
        body: { masterPassword: 'BobMasterPassword!2' },
    });
    assert.equal(bobReveal.status, 404);

    // 8. Lock & unlock JWT session
    const lockRes = await invokeHandler(db, {
        method: 'POST',
        pathname: '/api/auth/lock',
        headers: { authorization: `Bearer ${tokenA}` },
        body: {},
    });
    assert.equal(lockRes.status, 200);
    assert.equal(lockRes.payload.locked, true);
    const lockedToken = lockRes.payload.token;

    const blockedWhenLocked = await invokeHandler(db, {
        method: 'GET',
        pathname: '/api/vault',
        headers: { authorization: `Bearer ${lockedToken}` },
    });
    assert.equal(blockedWhenLocked.status, 423);

    const unlockRes = await invokeHandler(db, {
        method: 'POST',
        pathname: '/api/auth/unlock',
        headers: { authorization: `Bearer ${lockedToken}` },
        body: { masterPassword: 'AliceMasterPassword!1' },
    });
    assert.equal(unlockRes.status, 200);
    assert.equal(unlockRes.payload.locked, false);

    const listAfterUnlock = await invokeHandler(db, {
        method: 'GET',
        pathname: '/api/vault',
        headers: { authorization: `Bearer ${unlockRes.payload.token}` },
    });
    assert.equal(listAfterUnlock.status, 200);
    assert.equal(listAfterUnlock.payload.items.length, 1);
});

test('Web SSR + Express integration: cookie JWT, CSRF protection, lock screen, and HTML redaction', async () => {
    const db = createMockDb();
    const app = express();
    app.use(express.urlencoded({ extended: true }));
    app.use(express.json());
    app.use(express.static(path.join(__dirname, '..', 'public')));
    app.set('view engine', 'ejs');
    app.set('views', path.join(__dirname, '..', 'views'));

    // Wire a request handler backed by our mock DB and test JWT_SECRET
    process.env.JWT_SECRET = TEST_JWT_SECRET;
    const { handleRequest: reqHandler } = require('../lib/appHandler');
    app.use(async (req, res, next) => {
        try {
            await reqHandler({
                method: req.method,
                pathname: req.path,
                query: req.query || {},
                isHttps: false,
                env: process.env,
                getHeader: (n) => req.get(n) || '',
                getDb: async () => db,
                readBody: async () => req.body || {},
                renderHtml(viewName, locals, status, headers, cookies) {
                    Object.entries(headers || {}).forEach(([k, v]) => res.setHeader(k, v));
                    (cookies || []).forEach((c) => res.append('Set-Cookie', c));
                    return res.status(status).render(viewName, locals);
                },
                redirect(location, status, headers, cookies) {
                    Object.entries(headers || {}).forEach(([k, v]) => res.setHeader(k, v));
                    (cookies || []).forEach((c) => res.append('Set-Cookie', c));
                    return res.redirect(status, location);
                },
                json(payload, status, headers, cookies) {
                    Object.entries(headers || {}).forEach(([k, v]) => res.setHeader(k, v));
                    (cookies || []).forEach((c) => res.append('Set-Cookie', c));
                    return res.status(status).json(payload);
                },
                text(body, status, headers, cookies) {
                    Object.entries(headers || {}).forEach(([k, v]) => res.setHeader(k, v));
                    (cookies || []).forEach((c) => res.append('Set-Cookie', c));
                    return res.status(status).type('text/plain').send(body);
                },
            });
        } catch (e) {
            next(e);
        }
    });

    const server = http.createServer(app);
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();
    const base = `http://127.0.0.1:${port}`;

    try {
        // 1. Unauthenticated / renders simple Home page with interactive demo, attribution & GitHub links; /add redirects to /login
        const homeRes = await fetch(`${base}/`, { redirect: 'manual' });
        assert.equal(homeRes.status, 200);
        const homeHtml = await homeRes.text();
        assert.ok(homeHtml.includes('Keep passwords encrypted. Keep links locked.'));
        assert.equal(homeHtml.includes('Create vault'), false);
        assert.ok(homeHtml.includes('Create account'));
        assert.ok(homeHtml.includes('demo1234'));
        assert.ok(homeHtml.includes('Sujal Kathait'));
        assert.ok(homeHtml.includes('https://github.com/Sujalkathait/Dozy-Vault'));
        assert.ok(homeHtml.includes('https://github.com/Sujalkathait'));

        const unauthAddRes = await fetch(`${base}/add`, { redirect: 'manual' });
        assert.equal(unauthAddRes.status, 303);
        assert.equal(unauthAddRes.headers.get('location'), '/login');

        // 2. Register via web form
        const regRes = await fetch(`${base}/register`, {
            method: 'POST',
            redirect: 'manual',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: new URLSearchParams({
                name: 'Sujal',
                email: 'sujal@example.com',
                masterPassword: 'SujalMasterPassword!9',
                confirmPassword: 'SujalMasterPassword!9',
            }),
        });
        assert.equal(regRes.status, 303);
        const setCookie = regRes.headers.get('set-cookie');
        assert.ok(setCookie && setCookie.includes('vault_token='));
        assert.ok(setCookie.includes('HttpOnly'));
        const cookieToken = extractCookieToken([setCookie]);

        // 3. Load /add to obtain CSRF token
        const addPage = await fetch(`${base}/add`, {
            headers: { Cookie: `vault_token=${encodeURIComponent(cookieToken)}` },
        });
        assert.equal(addPage.status, 200);
        const addHtml = await addPage.text();
        const csrfMatch = addHtml.match(/name="_csrf" value="([^"]+)"/);
        assert.ok(csrfMatch, 'Expected CSRF token hidden field');
        const csrf = csrfMatch[1];

        // 4. Reject POST /add without valid CSRF
        const noCsrfRes = await fetch(`${base}/add`, {
            method: 'POST',
            redirect: 'manual',
            headers: {
                Cookie: `vault_token=${encodeURIComponent(cookieToken)}`,
                'Content-Type': 'application/x-www-form-urlencoded',
            },
            body: new URLSearchParams({
                title: 'Stripe',
                username: 'sujal@example.com',
                password: 'StripePassword!99',
                link: 'https://dashboard.stripe.com/secret-url',
                isLocked: 'true',
            }),
        });
        assert.equal(noCsrfRes.status, 403);

        // 5. Save locked entry with valid CSRF
        const saveRes = await fetch(`${base}/add`, {
            method: 'POST',
            redirect: 'manual',
            headers: {
                Cookie: `vault_token=${encodeURIComponent(cookieToken)}`,
                'Content-Type': 'application/x-www-form-urlencoded',
            },
            body: new URLSearchParams({
                _csrf: csrf,
                title: 'Stripe',
                category: 'Finance',
                username: 'sujal@example.com',
                password: 'StripePassword!99',
                link: 'https://dashboard.stripe.com/secret-url',
                isLocked: 'true',
            }),
        });
        assert.equal(saveRes.status, 303);

        // 6. Verify dashboard HTML renders entry WITHOUT leaking plaintext password or full secret URL
        const dashRes = await fetch(`${base}/`, {
            headers: { Cookie: `vault_token=${encodeURIComponent(cookieToken)}` },
        });
        assert.equal(dashRes.status, 200);
        assert.equal(dashRes.headers.get('cache-control'), 'no-store, no-cache, must-revalidate, private');
        const dashHtml = await dashRes.text();
        assert.ok(dashHtml.includes('Stripe'));
        assert.ok(dashHtml.includes('Locked link · dashboard.stripe.com'));
        assert.equal(dashHtml.includes('StripePassword!99'), false);
        assert.equal(dashHtml.includes('/secret-url'), false);

        // 7. Locked entry edit gate (/update/:id -> /update/:id/unlock -> /update/:id)
        const itemId = db._store.get('vault_items')[0]._id.toString();
        const lockedEditGate = await fetch(`${base}/update/${itemId}`, {
            headers: { Cookie: `vault_token=${encodeURIComponent(cookieToken)}` },
        });
        assert.equal(lockedEditGate.status, 200);
        const gateHtml = await lockedEditGate.text();
        assert.ok(gateHtml.includes('Unlock'));
        assert.equal(gateHtml.includes('StripePassword!99'), false);

        const unlockEntryRes = await fetch(`${base}/update/${itemId}/unlock`, {
            method: 'POST',
            redirect: 'manual',
            headers: {
                Cookie: `vault_token=${encodeURIComponent(cookieToken)}`,
                'Content-Type': 'application/x-www-form-urlencoded',
            },
            body: new URLSearchParams({
                _csrf: csrf,
                masterPassword: 'SujalMasterPassword!9',
            }),
        });
        assert.equal(unlockEntryRes.status, 303);
        const unlockCookieHeader = unlockEntryRes.headers.get('set-cookie');
        const unlockMatch = unlockCookieHeader.match(/vault_entry_unlock=([^;]+)/);
        assert.ok(unlockMatch, 'Expected vault_entry_unlock cookie');
        const entryUnlockCookie = decodeURIComponent(unlockMatch[1]);

        const unlockedEditPage = await fetch(`${base}/update/${itemId}`, {
            headers: {
                Cookie: `vault_token=${encodeURIComponent(cookieToken)}; vault_entry_unlock=${encodeURIComponent(entryUnlockCookie)}`,
            },
        });
        assert.equal(unlockedEditPage.status, 200);
        const editHtml = await unlockedEditPage.text();
        assert.ok(editHtml.includes('StripePassword!99'));
        assert.ok(editHtml.includes('https://dashboard.stripe.com/secret-url'));

        // 8. Lock vault via web UI (/lock -> /unlock -> / -> /logout)
        const webLockRes = await fetch(`${base}/lock`, {
            method: 'POST',
            redirect: 'manual',
            headers: {
                Cookie: `vault_token=${encodeURIComponent(cookieToken)}`,
                'Content-Type': 'application/x-www-form-urlencoded',
            },
            body: new URLSearchParams({ _csrf: csrf }),
        });
        assert.equal(webLockRes.status, 303);
        assert.equal(webLockRes.headers.get('location'), '/unlock');
        const lockedCookieToken = extractCookieToken([webLockRes.headers.get('set-cookie')]);

        const lockedDashRedirect = await fetch(`${base}/`, {
            redirect: 'manual',
            headers: { Cookie: `vault_token=${encodeURIComponent(lockedCookieToken)}` },
        });
        assert.equal(lockedDashRedirect.status, 303);
        assert.equal(lockedDashRedirect.headers.get('location'), '/unlock');

        const webUnlockBad = await fetch(`${base}/unlock`, {
            method: 'POST',
            redirect: 'manual',
            headers: {
                Cookie: `vault_token=${encodeURIComponent(lockedCookieToken)}`,
                'Content-Type': 'application/x-www-form-urlencoded',
            },
            body: new URLSearchParams({ _csrf: csrf, masterPassword: 'wrong' }),
        });
        assert.equal(webUnlockBad.status, 401);

        const webUnlockGood = await fetch(`${base}/unlock`, {
            method: 'POST',
            redirect: 'manual',
            headers: {
                Cookie: `vault_token=${encodeURIComponent(lockedCookieToken)}`,
                'Content-Type': 'application/x-www-form-urlencoded',
            },
            body: new URLSearchParams({ _csrf: csrf, masterPassword: 'SujalMasterPassword!9' }),
        });
        assert.equal(webUnlockGood.status, 303);
        assert.equal(webUnlockGood.headers.get('location'), '/');
        let activeCookie = extractCookieToken([webUnlockGood.headers.get('set-cookie')]);

        // 8b. Profile page: update profile, change master password, and delete account (typing DELETE + master password)
        const profilePage = await fetch(`${base}/profile`, {
            headers: { Cookie: `vault_token=${encodeURIComponent(activeCookie)}` },
        });
        assert.equal(profilePage.status, 200);
        const profileHtml = await profilePage.text();
        assert.ok(profileHtml.includes('Profile &amp; Account'));
        const profCsrf = profileHtml.match(/name="_csrf" value="([^"]+)"/)[1];

        const updateProfileRes = await fetch(`${base}/profile`, {
            method: 'POST',
            headers: {
                Cookie: `vault_token=${encodeURIComponent(activeCookie)}`,
                'Content-Type': 'application/x-www-form-urlencoded',
            },
            body: new URLSearchParams({
                _csrf: profCsrf,
                name: 'Sujal Updated',
                email: 'sujal.new@example.com',
            }),
        });
        assert.equal(updateProfileRes.status, 200);
        const updatedProfileHtml = await updateProfileRes.text();
        assert.ok(updatedProfileHtml.includes('Profile saved.'));
        activeCookie = extractCookieToken([updateProfileRes.headers.get('set-cookie')]);
        const nextCsrf = updatedProfileHtml.match(/name="_csrf" value="([^"]+)"/)[1];

        const changePwRes = await fetch(`${base}/profile/password`, {
            method: 'POST',
            headers: {
                Cookie: `vault_token=${encodeURIComponent(activeCookie)}`,
                'Content-Type': 'application/x-www-form-urlencoded',
            },
            body: new URLSearchParams({
                _csrf: nextCsrf,
                currentPassword: 'SujalMasterPassword!9',
                newPassword: 'SujalNewMasterPassword!2027',
                confirmPassword: 'SujalNewMasterPassword!2027',
            }),
        });
        assert.equal(changePwRes.status, 200);
        const changedPwHtml = await changePwRes.text();
        assert.ok(changedPwHtml.includes('Master password updated.'));
        activeCookie = extractCookieToken([changePwRes.headers.get('set-cookie')]);
        const delCsrf = changedPwHtml.match(/name="_csrf" value="([^"]+)"/)[1];

        // Existing encrypted item still decrypts using the NEW master password
        const revealAfterPwChange = await fetch(`${base}/api/vault/${itemId}/reveal`, {
            method: 'POST',
            headers: {
                Cookie: `vault_token=${encodeURIComponent(activeCookie)}`,
                'Content-Type': 'application/json',
                'X-CSRF-Token': delCsrf,
            },
            body: JSON.stringify({ masterPassword: 'SujalNewMasterPassword!2027' }),
        });
        assert.equal(revealAfterPwChange.status, 200);
        const revealedJson = await revealAfterPwChange.json();
        assert.equal(revealedJson.password, 'StripePassword!99');

        // Delete account requires typing DELETE + valid master password
        const delBadConfirm = await fetch(`${base}/profile/delete`, {
            method: 'POST',
            redirect: 'manual',
            headers: {
                Cookie: `vault_token=${encodeURIComponent(activeCookie)}`,
                'Content-Type': 'application/x-www-form-urlencoded',
            },
            body: new URLSearchParams({
                _csrf: delCsrf,
                confirmText: 'nope',
                masterPassword: 'SujalNewMasterPassword!2027',
            }),
        });
        assert.equal(delBadConfirm.status, 400);

        const delOk = await fetch(`${base}/profile/delete`, {
            method: 'POST',
            redirect: 'manual',
            headers: {
                Cookie: `vault_token=${encodeURIComponent(activeCookie)}`,
                'Content-Type': 'application/x-www-form-urlencoded',
            },
            body: new URLSearchParams({
                _csrf: delCsrf,
                confirmText: 'DELETE',
                masterPassword: 'SujalNewMasterPassword!2027',
            }),
        });
        assert.equal(delOk.status, 303);
        assert.equal(delOk.headers.get('location'), '/login?deleted=1');
        assert.equal(db._store.get('users').length, 0);
        assert.equal(db._store.get('vault_items').length, 0);

        const deletedNoticePage = await fetch(`${base}/login?deleted=1`);
        assert.equal(deletedNoticePage.status, 200);
        assert.ok((await deletedNoticePage.text()).includes('permanently deleted'));

        // 9. Static assets served
        const cssRes = await fetch(`${base}/style.css`);
        assert.equal(cssRes.status, 200);
        const jsRes = await fetch(`${base}/vault.js`);
        assert.equal(jsRes.status, 200);
    } finally {
        await new Promise((resolve) => server.close(resolve));
    }
});
