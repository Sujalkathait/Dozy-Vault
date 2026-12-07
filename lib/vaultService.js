'use strict';

const { ObjectId } = require('mongodb');
const {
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
    computeCsrfToken,
    randomBytes,
    toBase64Url,
} = require('./crypto');
const {
    normalizeEmail,
    validateName,
    validateMasterPassword,
    normalizeAndValidateUrl,
    normalizeCategory,
    maskUsername,
} = require('./validation');

const TOKEN_COOKIE_NAME = 'vault_token';
const UNLOCK_COOKIE_NAME = 'vault_entry_unlock';
const JWT_TTL_SECONDS = 86400; // 24 hours

function toObjectId(id) {
    if (!id || !ObjectId.isValid(id)) return null;
    return new ObjectId(id);
}

async function issueSessionJwt(jwtSecret, user, dekBytes = null, jti = null) {
    const tokenId = jti || toBase64Url(randomBytes(16));
    const userId = user._id ? user._id.toString() : String(user.id);
    const locked = !dekBytes;

    const claims = {
        sub: userId,
        email: user.email,
        name: user.name,
        jti: tokenId,
        locked,
    };

    if (!locked) {
        claims.vk = await sealVaultKeyForJwt(dekBytes, jwtSecret, userId, tokenId);
    }

    const token = await signJwt(claims, jwtSecret, JWT_TTL_SECONDS);
    const csrfToken = await computeCsrfToken(jwtSecret, tokenId);
    return { token, csrfToken, locked, jti: tokenId };
}

async function registerUser(db, jwtSecret, { name, email, masterPassword }) {
    const cleanName = validateName(name);
    if (!cleanName) {
        return { ok: false, status: 400, error: 'Please enter your name (1–80 characters).' };
    }
    const cleanEmail = normalizeEmail(email);
    if (!cleanEmail) {
        return { ok: false, status: 400, error: 'Please enter a valid email address.' };
    }
    const pwCheck = validateMasterPassword(masterPassword, { minLength: 8 });
    if (!pwCheck.valid) {
        return { ok: false, status: 400, error: pwCheck.error };
    }

    const users = db.collection('users');
    const existing = await users.findOne({ email: cleanEmail });
    if (existing) {
        return { ok: false, status: 409, error: 'An account with this email already exists.' };
    }

    const userId = new ObjectId();
    const { salt: authSalt, hash: authHash } = await hashMasterPassword(pwCheck.value);
    const { dekBytes, vaultSalt, encryptedVaultKey } = await createUserKeyBundle(
        pwCheck.value,
        userId.toString()
    );

    const now = new Date();
    const doc = {
        _id: userId,
        name: cleanName,
        email: cleanEmail,
        authSalt,
        authHash,
        vaultSalt,
        encryptedVaultKey,
        createdAt: now,
        updatedAt: now,
    };

    try {
        await users.createIndex({ email: 1 }, { unique: true });
        await db.collection('vault_items').createIndex({ userId: 1, updatedAt: -1 });
    } catch {
        // Ignore index permission errors; uniqueness is still checked below
    }

    try {
        await users.insertOne(doc);
    } catch (err) {
        if (err && err.code === 11000) {
            return { ok: false, status: 409, error: 'An account with this email already exists.' };
        }
        throw err;
    }

    const session = await issueSessionJwt(jwtSecret, doc, dekBytes);
    return {
        ok: true,
        status: 201,
        token: session.token,
        csrfToken: session.csrfToken,
        user: {
            id: userId.toString(),
            name: cleanName,
            email: cleanEmail,
        },
    };
}

async function loginUser(db, jwtSecret, { email, masterPassword }) {
    const cleanEmail = normalizeEmail(email);
    if (!cleanEmail || typeof masterPassword !== 'string' || !masterPassword) {
        return { ok: false, status: 400, error: 'Email and master password are required.' };
    }
    if (masterPassword.length > 256) {
        return { ok: false, status: 401, error: 'Invalid email or master password.' };
    }

    const users = db.collection('users');
    const user = await users.findOne({ email: cleanEmail });
    if (!user) {
        // Perform equivalent PBKDF2 work to reduce user-enumeration timing leaks
        await hashMasterPassword(masterPassword);
        return { ok: false, status: 401, error: 'Invalid email or master password.' };
    }

    const valid = await verifyMasterPassword(masterPassword, user.authSalt, user.authHash);
    if (!valid) {
        return { ok: false, status: 401, error: 'Invalid email or master password.' };
    }

    const dekBytes = await unwrapUserVaultKey(
        masterPassword,
        user.vaultSalt,
        user.encryptedVaultKey,
        user._id.toString()
    );
    const session = await issueSessionJwt(jwtSecret, user, dekBytes);
    return {
        ok: true,
        status: 200,
        token: session.token,
        csrfToken: session.csrfToken,
        user: {
            id: user._id.toString(),
            name: user.name,
            email: user.email,
        },
    };
}

async function resolveSession(jwtToken, jwtSecret) {
    if (!jwtToken) {
        return { authenticated: false, locked: false, user: null, dekBytes: null, csrfToken: null, jti: null };
    }
    const payload = await verifyJwt(jwtToken, jwtSecret);
    if (!payload) {
        return { authenticated: false, locked: false, user: null, dekBytes: null, csrfToken: null, jti: null };
    }

    const user = {
        id: payload.sub,
        email: payload.email,
        name: payload.name,
    };
    const csrfToken = await computeCsrfToken(jwtSecret, payload.jti || payload.sub);

    if (payload.locked === true || !payload.vk) {
        return {
            authenticated: true,
            locked: true,
            user,
            dekBytes: null,
            csrfToken,
            jti: payload.jti,
            exp: payload.exp,
        };
    }

    try {
        const dekBytes = await unsealVaultKeyFromJwt(
            payload.vk,
            jwtSecret,
            payload.sub,
            payload.jti
        );
        return {
            authenticated: true,
            locked: false,
            user,
            dekBytes,
            csrfToken,
            jti: payload.jti,
            exp: payload.exp,
        };
    } catch {
        return { authenticated: false, locked: false, user: null, dekBytes: null, csrfToken: null, jti: null };
    }
}

async function lockSession(session, jwtSecret) {
    const res = await issueSessionJwt(jwtSecret, session.user, null, session.jti);
    return res.token;
}

async function unlockSession(db, jwtSecret, userId, masterPassword) {
    const oid = toObjectId(userId);
    if (!oid || typeof masterPassword !== 'string' || !masterPassword || masterPassword.length > 256) {
        return { ok: false, status: 401, error: 'Incorrect master password.' };
    }

    const user = await db.collection('users').findOne({ _id: oid });
    if (!user) {
        return { ok: false, status: 401, error: 'Account not found.' };
    }

    const valid = await verifyMasterPassword(masterPassword, user.authSalt, user.authHash);
    if (!valid) {
        return { ok: false, status: 401, error: 'Incorrect master password.' };
    }

    const dekBytes = await unwrapUserVaultKey(
        masterPassword,
        user.vaultSalt,
        user.encryptedVaultKey,
        user._id.toString()
    );
    const session = await issueSessionJwt(jwtSecret, user, dekBytes);
    return {
        ok: true,
        status: 200,
        token: session.token,
        csrfToken: session.csrfToken,
        user: {
            id: user._id.toString(),
            name: user.name,
            email: user.email,
        },
    };
}

async function verifyUserMasterPassword(db, userId, masterPassword) {
    const oid = toObjectId(userId);
    if (!oid || typeof masterPassword !== 'string' || !masterPassword || masterPassword.length > 256) {
        return false;
    }
    const user = await db.collection('users').findOne({ _id: oid });
    if (!user) return false;
    return verifyMasterPassword(masterPassword, user.authSalt, user.authHash);
}

function extractUrlMeta(urlString) {
    if (!urlString) return { linkHost: null, linkProtocol: null };
    try {
        const parsed = new URL(urlString);
        return {
            linkHost: parsed.hostname,
            linkProtocol: parsed.protocol.replace(':', '').toLowerCase(),
        };
    } catch {
        return { linkHost: null, linkProtocol: null };
    }
}

async function safeDecryptField(dekBytes, ciphertext, aad) {
    if (!ciphertext) return '';
    return decryptText(dekBytes, ciphertext, aad);
}

async function listVaultItems(db, userId, dekBytes) {
    const userOid = toObjectId(userId);
    if (!userOid) return [];

    const docs = await db
        .collection('vault_items')
        .find({ userId: userOid })
        .sort({ updatedAt: -1, createdAt: -1 })
        .toArray();

    const uid = userOid.toString();
    const results = [];
    for (const doc of docs) {
        try {
            const title = await safeDecryptField(dekBytes, doc.encryptedTitle, `${uid}:title`);
            const username = await safeDecryptField(dekBytes, doc.encryptedUsername, `${uid}:username`);
            const link = doc.encryptedLink
                ? await safeDecryptField(dekBytes, doc.encryptedLink, `${uid}:link`)
                : '';
            const notes = doc.encryptedNotes
                ? await safeDecryptField(dekBytes, doc.encryptedNotes, `${uid}:notes`)
                : '';
            const { linkHost, linkProtocol } = extractUrlMeta(link);
            const isLocked = Boolean(doc.isLocked);

            results.push({
                _id: doc._id.toString(),
                title,
                category: doc.category || 'Login',
                usernameDisplay: isLocked ? maskUsername(username) : username,
                hasUsername: Boolean(username),
                hasLink: Boolean(link),
                linkHost,
                linkProtocol,
                linkDisplay: link
                    ? isLocked
                        ? `Locked link · ${linkHost || 'protected'}`
                        : linkHost || link
                    : null,
                hasNotes: Boolean(notes),
                notesPreview: isLocked ? '' : notes,
                isLocked,
                createdAt: doc.createdAt,
                updatedAt: doc.updatedAt,
                decryptError: false,
            });
        } catch {
            results.push({
                _id: doc._id.toString(),
                title: 'Encrypted Entry',
                category: doc.category || 'Login',
                usernameDisplay: '',
                hasUsername: false,
                hasLink: Boolean(doc.hasLink),
                linkHost: null,
                linkProtocol: null,
                linkDisplay: doc.hasLink ? 'Locked link' : null,
                hasNotes: false,
                notesPreview: '',
                isLocked: Boolean(doc.isLocked),
                createdAt: doc.createdAt,
                updatedAt: doc.updatedAt,
                decryptError: true,
            });
        }
    }
    return results;
}

function validateVaultPayload(input, { requirePassword = true } = {}) {
    const title = String(input.title || '').trim();
    if (!title || title.length > 120) {
        return { ok: false, error: 'Title / site name is required (max 120 characters).' };
    }

    const username = String(input.username || '').trim();
    if (username.length > 254) {
        return { ok: false, error: 'Username / email cannot exceed 254 characters.' };
    }

    const password = typeof input.password === 'string' ? input.password : '';
    if (requirePassword && !password) {
        return { ok: false, error: 'Password is required.' };
    }
    if (password.length > 1024) {
        return { ok: false, error: 'Password cannot exceed 1024 characters.' };
    }

    const linkCheck = normalizeAndValidateUrl(input.link);
    if (!linkCheck.valid) {
        return { ok: false, error: linkCheck.error };
    }

    const notes = String(input.notes || '').trim();
    if (notes.length > 4000) {
        return { ok: false, error: 'Notes cannot exceed 4000 characters.' };
    }

    const category = normalizeCategory(input.category);
    const isLocked = input.isLocked === true || input.isLocked === 'on' || input.isLocked === 'true' || input.isLocked === '1';

    return {
        ok: true,
        data: {
            title,
            username,
            password,
            link: linkCheck.url,
            notes,
            category,
            isLocked,
        },
    };
}

async function createVaultItem(db, userId, dekBytes, input) {
    const userOid = toObjectId(userId);
    if (!userOid) {
        return { ok: false, status: 401, error: 'Invalid user session.' };
    }

    const validated = validateVaultPayload(input, { requirePassword: true });
    if (!validated.ok) {
        return { ok: false, status: 400, error: validated.error };
    }

    const { title, username, password, link, notes, category, isLocked } = validated.data;
    const uid = userOid.toString();
    const now = new Date();

    const doc = {
        userId: userOid,
        category,
        encryptedTitle: await encryptText(dekBytes, title, `${uid}:title`),
        encryptedUsername: await encryptText(dekBytes, username, `${uid}:username`),
        encryptedPassword: await encryptText(dekBytes, password, `${uid}:password`),
        encryptedLink: link ? await encryptText(dekBytes, link, `${uid}:link`) : null,
        encryptedNotes: notes ? await encryptText(dekBytes, notes, `${uid}:notes`) : null,
        hasLink: Boolean(link),
        isLocked,
        createdAt: now,
        updatedAt: now,
    };

    const result = await db.collection('vault_items').insertOne(doc);
    return {
        ok: true,
        status: 201,
        id: result.insertedId.toString(),
    };
}

async function findOwnedVaultDoc(db, userId, itemId) {
    const userOid = toObjectId(userId);
    const itemOid = toObjectId(itemId);
    if (!userOid || !itemOid) return null;
    return db.collection('vault_items').findOne({ _id: itemOid, userId: userOid });
}

async function decryptFullVaultDoc(doc, userId, dekBytes) {
    const uid = String(userId);
    const title = await safeDecryptField(dekBytes, doc.encryptedTitle, `${uid}:title`);
    const username = await safeDecryptField(dekBytes, doc.encryptedUsername, `${uid}:username`);
    const password = await safeDecryptField(dekBytes, doc.encryptedPassword, `${uid}:password`);
    const link = doc.encryptedLink
        ? await safeDecryptField(dekBytes, doc.encryptedLink, `${uid}:link`)
        : '';
    const notes = doc.encryptedNotes
        ? await safeDecryptField(dekBytes, doc.encryptedNotes, `${uid}:notes`)
        : '';

    return {
        _id: doc._id.toString(),
        title,
        username,
        password,
        link,
        notes,
        category: doc.category || 'Login',
        isLocked: Boolean(doc.isLocked),
        createdAt: doc.createdAt,
        updatedAt: doc.updatedAt,
    };
}

async function updateVaultItem(db, userId, dekBytes, itemId, input) {
    const doc = await findOwnedVaultDoc(db, userId, itemId);
    if (!doc) {
        return { ok: false, status: 404, error: 'Vault entry not found.' };
    }

    const validated = validateVaultPayload(input, { requirePassword: false });
    if (!validated.ok) {
        return { ok: false, status: 400, error: validated.error };
    }

    const { title, username, password, link, notes, category, isLocked } = validated.data;
    const uid = String(userId);
    const updates = {
        category,
        encryptedTitle: await encryptText(dekBytes, title, `${uid}:title`),
        encryptedUsername: await encryptText(dekBytes, username, `${uid}:username`),
        encryptedLink: link ? await encryptText(dekBytes, link, `${uid}:link`) : null,
        encryptedNotes: notes ? await encryptText(dekBytes, notes, `${uid}:notes`) : null,
        hasLink: Boolean(link),
        isLocked,
        updatedAt: new Date(),
    };

    if (password) {
        updates.encryptedPassword = await encryptText(dekBytes, password, `${uid}:password`);
    }

    await db
        .collection('vault_items')
        .updateOne({ _id: doc._id, userId: doc.userId }, { $set: updates });

    return { ok: true, status: 200 };
}

async function deleteVaultItem(db, userId, itemId) {
    const userOid = toObjectId(userId);
    const itemOid = toObjectId(itemId);
    if (!userOid || !itemOid) return { ok: false, status: 404 };

    const res = await db.collection('vault_items').deleteOne({ _id: itemOid, userId: userOid });
    if (res.deletedCount === 0) {
        return { ok: false, status: 404 };
    }
    return { ok: true, status: 200 };
}

async function setVaultItemLock(db, userId, itemId, isLocked) {
    const userOid = toObjectId(userId);
    const itemOid = toObjectId(itemId);
    if (!userOid || !itemOid) return { ok: false, status: 404 };

    const res = await db.collection('vault_items').updateOne(
        { _id: itemOid, userId: userOid },
        { $set: { isLocked: Boolean(isLocked), updatedAt: new Date() } }
    );
    if (res.matchedCount === 0) return { ok: false, status: 404 };
    return { ok: true, status: 200 };
}

async function updateUserProfile(db, jwtSecret, userId, dekBytes, { name, email }) {
    const userOid = toObjectId(userId);
    if (!userOid) {
        return { ok: false, status: 401, error: 'Invalid session.' };
    }
    const cleanName = validateName(name);
    if (!cleanName) {
        return { ok: false, status: 400, error: 'Please enter your name (1–80 characters).' };
    }
    const cleanEmail = normalizeEmail(email);
    if (!cleanEmail) {
        return { ok: false, status: 400, error: 'Please enter a valid email address.' };
    }

    const users = db.collection('users');
    const existing = await users.findOne({ email: cleanEmail });
    if (existing && !existing._id.equals(userOid)) {
        return { ok: false, status: 409, error: 'That email is already used by another account.' };
    }

    const now = new Date();
    try {
        await users.updateOne(
            { _id: userOid },
            { $set: { name: cleanName, email: cleanEmail, updatedAt: now } }
        );
    } catch (err) {
        if (err && err.code === 11000) {
            return { ok: false, status: 409, error: 'That email is already used by another account.' };
        }
        throw err;
    }

    const updatedUser = { _id: userOid, name: cleanName, email: cleanEmail };
    const session = await issueSessionJwt(jwtSecret, updatedUser, dekBytes);
    return {
        ok: true,
        status: 200,
        token: session.token,
        csrfToken: session.csrfToken,
        user: {
            id: userOid.toString(),
            name: cleanName,
            email: cleanEmail,
        },
    };
}

async function changeUserMasterPassword(
    db,
    jwtSecret,
    userId,
    { currentPassword, newPassword }
) {
    const userOid = toObjectId(userId);
    if (!userOid) {
        return { ok: false, status: 401, error: 'Invalid session.' };
    }
    if (typeof currentPassword !== 'string' || !currentPassword || currentPassword.length > 256) {
        return { ok: false, status: 400, error: 'Current master password is required.' };
    }
    const pwCheck = validateMasterPassword(newPassword, { minLength: 8 });
    if (!pwCheck.valid) {
        return { ok: false, status: 400, error: pwCheck.error };
    }

    const users = db.collection('users');
    const user = await users.findOne({ _id: userOid });
    if (!user) {
        return { ok: false, status: 404, error: 'Account not found.' };
    }

    const valid = await verifyMasterPassword(currentPassword, user.authSalt, user.authHash);
    if (!valid) {
        return { ok: false, status: 403, error: 'Current master password is incorrect.' };
    }

    const dekBytes = await unwrapUserVaultKey(
        currentPassword,
        user.vaultSalt,
        user.encryptedVaultKey,
        userOid.toString()
    );

    const { salt: newAuthSalt, hash: newAuthHash } = await hashMasterPassword(pwCheck.value);
    const { vaultSalt: newVaultSalt, encryptedVaultKey: newEncryptedVaultKey } =
        await wrapExistingVaultKey(pwCheck.value, dekBytes, userOid.toString());

    await users.updateOne(
        { _id: userOid },
        {
            $set: {
                authSalt: newAuthSalt,
                authHash: newAuthHash,
                vaultSalt: newVaultSalt,
                encryptedVaultKey: newEncryptedVaultKey,
                updatedAt: new Date(),
            },
        }
    );

    const updatedSession = await issueSessionJwt(jwtSecret, user, dekBytes);
    return {
        ok: true,
        status: 200,
        token: updatedSession.token,
        csrfToken: updatedSession.csrfToken,
    };
}

async function deleteUserAccount(db, userId, { confirmText, masterPassword }) {
    const userOid = toObjectId(userId);
    if (!userOid) {
        return { ok: false, status: 401, error: 'Invalid session.' };
    }
    if (String(confirmText || '').trim().toUpperCase() !== 'DELETE') {
        return {
            ok: false,
            status: 400,
            error: 'Please type DELETE to confirm permanent account deletion.',
        };
    }
    if (typeof masterPassword !== 'string' || !masterPassword || masterPassword.length > 256) {
        return { ok: false, status: 400, error: 'Master password is required.' };
    }

    const users = db.collection('users');
    const user = await users.findOne({ _id: userOid });
    if (!user) {
        return { ok: false, status: 404, error: 'Account not found.' };
    }

    const valid = await verifyMasterPassword(masterPassword, user.authSalt, user.authHash);
    if (!valid) {
        return { ok: false, status: 403, error: 'Incorrect master password.' };
    }

    await db.collection('vault_items').deleteMany({ userId: userOid });
    await users.deleteOne({ _id: userOid });
    return { ok: true, status: 200 };
}

module.exports = {
    TOKEN_COOKIE_NAME,
    UNLOCK_COOKIE_NAME,
    JWT_TTL_SECONDS,
    registerUser,
    loginUser,
    resolveSession,
    lockSession,
    unlockSession,
    verifyUserMasterPassword,
    listVaultItems,
    createVaultItem,
    findOwnedVaultDoc,
    decryptFullVaultDoc,
    updateVaultItem,
    deleteVaultItem,
    setVaultItemLock,
    updateUserProfile,
    changeUserMasterPassword,
    deleteUserAccount,
};
