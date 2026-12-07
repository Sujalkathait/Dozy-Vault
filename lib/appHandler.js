'use strict';

const {
    verifyCsrfToken,
    createScopedToken,
    verifyScopedToken,
} = require('./crypto');
const {
    CATEGORIES,
    parseCookies,
    serializeCookie,
    getJwtSecret,
} = require('./validation');
const {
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
} = require('./vaultService');

const SECURITY_HEADERS = {
    'Cache-Control': 'no-store, no-cache, must-revalidate, private',
    'Pragma': 'no-cache',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
};

function buildSessionCookie(token, isHttps) {
    return serializeCookie(TOKEN_COOKIE_NAME, token, {
        httpOnly: true,
        sameSite: 'Lax',
        path: '/',
        maxAge: JWT_TTL_SECONDS,
        secure: isHttps,
    });
}

function buildClearSessionCookie(isHttps) {
    return serializeCookie(TOKEN_COOKIE_NAME, '', {
        httpOnly: true,
        sameSite: 'Lax',
        path: '/',
        maxAge: 0,
        secure: isHttps,
    });
}

function buildEntryUnlockCookie(itemId, proofToken, isHttps) {
    return serializeCookie(UNLOCK_COOKIE_NAME, proofToken, {
        httpOnly: true,
        sameSite: 'Lax',
        path: `/update/${itemId}`,
        maxAge: 600,
        secure: isHttps,
    });
}

function buildClearEntryUnlockCookie(itemId, isHttps) {
    return serializeCookie(UNLOCK_COOKIE_NAME, '', {
        httpOnly: true,
        sameSite: 'Lax',
        path: `/update/${itemId}`,
        maxAge: 0,
        secure: isHttps,
    });
}

function extractAuthToken(ctx, cookies) {
    const authHeader = ctx.getHeader('authorization') || '';
    const match = authHeader.match(/^Bearer\s+(.+)$/i);
    if (match) {
        return { token: match[1].trim(), authMode: 'bearer' };
    }
    if (cookies[TOKEN_COOKIE_NAME]) {
        return { token: cookies[TOKEN_COOKIE_NAME], authMode: 'cookie' };
    }
    return { token: null, authMode: 'none' };
}

function isMutatingMethod(method) {
    return method === 'POST' || method === 'PUT' || method === 'DELETE' || method === 'PATCH';
}

async function checkCsrfIfCookieAuth(ctx, session, authMode, body, jwtSecret) {
    if (authMode !== 'cookie' || !isMutatingMethod(ctx.method)) {
        return true;
    }
    const candidate = ctx.getHeader('x-csrf-token') || (body && body._csrf) || '';
    return verifyCsrfToken(jwtSecret, session.jti || session.user.id, candidate);
}

function sendJson(ctx, payload, status = 200, cookies = []) {
    return ctx.json(payload, status, { ...SECURITY_HEADERS }, cookies);
}

function sendHtml(ctx, viewName, locals = {}, status = 200, cookies = []) {
    return ctx.renderHtml(viewName, locals, status, { ...SECURITY_HEADERS }, cookies);
}

function sendRedirect(ctx, location, status = 303, cookies = []) {
    return ctx.redirect(location, status, { ...SECURITY_HEADERS }, cookies);
}

async function handleRequest(ctx) {
    const method = ctx.method.toUpperCase();
    const pathname = ctx.pathname;

    if (method === 'GET' && pathname === '/api/health') {
        return sendJson(ctx, { ok: true, service: 'dozy-vault' }, 200);
    }

    let jwtSecret;
    try {
        jwtSecret = getJwtSecret(ctx.env);
    } catch (err) {
        if (pathname.startsWith('/api/')) {
            return sendJson(ctx, { error: err.message }, 500);
        }
        return ctx.text(`Configuration error: ${err.message}`, 500, SECURITY_HEADERS);
    }

    const cookies = parseCookies(ctx.getHeader('cookie'));
    const { token, authMode } = extractAuthToken(ctx, cookies);
    const session = await resolveSession(token, jwtSecret);

    // =========================================================================
    // JSON API Routes (/api/...)
    // =========================================================================
    if (pathname.startsWith('/api/')) {
        if (method === 'POST' && pathname === '/api/auth/register') {
            const body = await ctx.readBody();
            const db = await ctx.getDb();
            const res = await registerUser(db, jwtSecret, {
                name: body.name,
                email: body.email,
                masterPassword: body.masterPassword,
            });
            if (!res.ok) {
                return sendJson(ctx, { error: res.error }, res.status);
            }
            return sendJson(ctx, { token: res.token, user: res.user }, 201);
        }

        if (method === 'POST' && pathname === '/api/auth/login') {
            const body = await ctx.readBody();
            const db = await ctx.getDb();
            const res = await loginUser(db, jwtSecret, {
                email: body.email,
                masterPassword: body.masterPassword,
            });
            if (!res.ok) {
                return sendJson(ctx, { error: res.error }, res.status);
            }
            return sendJson(ctx, { token: res.token, user: res.user }, 200);
        }

        if (!session.authenticated) {
            return sendJson(ctx, { error: 'Authentication required. Please sign in.' }, 401);
        }

        if (method === 'GET' && pathname === '/api/auth/me') {
            return sendJson(ctx, { user: session.user, locked: session.locked }, 200);
        }

        if (method === 'POST' && pathname === '/api/auth/lock') {
            const body = await ctx.readBody();
            if (!(await checkCsrfIfCookieAuth(ctx, session, authMode, body, jwtSecret))) {
                return sendJson(ctx, { error: 'Invalid CSRF token.' }, 403);
            }
            const lockedToken = await lockSession(session, jwtSecret);
            const setCookies = authMode === 'cookie' ? [buildSessionCookie(lockedToken, ctx.isHttps)] : [];
            return sendJson(ctx, { token: lockedToken, locked: true }, 200, setCookies);
        }

        if (method === 'POST' && pathname === '/api/auth/unlock') {
            const body = await ctx.readBody();
            if (!(await checkCsrfIfCookieAuth(ctx, session, authMode, body, jwtSecret))) {
                return sendJson(ctx, { error: 'Invalid CSRF token.' }, 403);
            }
            const db = await ctx.getDb();
            const res = await unlockSession(db, jwtSecret, session.user.id, body.masterPassword);
            if (!res.ok) {
                return sendJson(ctx, { error: res.error }, 403);
            }
            const setCookies = authMode === 'cookie' ? [buildSessionCookie(res.token, ctx.isHttps)] : [];
            return sendJson(ctx, { token: res.token, locked: false, user: res.user }, 200, setCookies);
        }

        if (method === 'POST' && pathname === '/api/auth/password') {
            const body = await ctx.readBody();
            if (!(await checkCsrfIfCookieAuth(ctx, session, authMode, body, jwtSecret))) {
                return sendJson(ctx, { error: 'Invalid CSRF token.' }, 403);
            }
            const db = await ctx.getDb();
            const res = await changeUserMasterPassword(db, jwtSecret, session.user.id, {
                currentPassword: body.currentPassword,
                newPassword: body.newPassword,
            });
            if (!res.ok) {
                return sendJson(ctx, { error: res.error }, res.status);
            }
            const setCookies = authMode === 'cookie' ? [buildSessionCookie(res.token, ctx.isHttps)] : [];
            return sendJson(ctx, { token: res.token, ok: true }, 200, setCookies);
        }

        if (method === 'DELETE' && pathname === '/api/auth/account') {
            const body = await ctx.readBody();
            if (!(await checkCsrfIfCookieAuth(ctx, session, authMode, body, jwtSecret))) {
                return sendJson(ctx, { error: 'Invalid CSRF token.' }, 403);
            }
            const db = await ctx.getDb();
            const res = await deleteUserAccount(db, session.user.id, {
                confirmText: body.confirmText,
                masterPassword: body.masterPassword,
            });
            if (!res.ok) {
                return sendJson(ctx, { error: res.error }, res.status);
            }
            const setCookies = authMode === 'cookie' ? [buildClearSessionCookie(ctx.isHttps)] : [];
            return sendJson(ctx, { ok: true }, 200, setCookies);
        }

        if (session.locked || !session.dekBytes) {
            return sendJson(ctx, { error: 'Vault is locked. Unlock with your master password.', locked: true }, 423);
        }

        if (method === 'PUT' && pathname === '/api/auth/profile') {
            const body = await ctx.readBody();
            if (!(await checkCsrfIfCookieAuth(ctx, session, authMode, body, jwtSecret))) {
                return sendJson(ctx, { error: 'Invalid CSRF token.' }, 403);
            }
            const db = await ctx.getDb();
            const res = await updateUserProfile(db, jwtSecret, session.user.id, session.dekBytes, {
                name: body.name,
                email: body.email,
            });
            if (!res.ok) {
                return sendJson(ctx, { error: res.error }, res.status);
            }
            const setCookies = authMode === 'cookie' ? [buildSessionCookie(res.token, ctx.isHttps)] : [];
            return sendJson(ctx, { token: res.token, user: res.user }, 200, setCookies);
        }

        if (method === 'GET' && pathname === '/api/vault') {
            const db = await ctx.getDb();
            const items = await listVaultItems(db, session.user.id, session.dekBytes);
            return sendJson(ctx, { items }, 200);
        }

        if (method === 'POST' && pathname === '/api/vault') {
            const body = await ctx.readBody();
            if (!(await checkCsrfIfCookieAuth(ctx, session, authMode, body, jwtSecret))) {
                return sendJson(ctx, { error: 'Invalid CSRF token.' }, 403);
            }
            const db = await ctx.getDb();
            const res = await createVaultItem(db, session.user.id, session.dekBytes, body);
            if (!res.ok) {
                return sendJson(ctx, { error: res.error }, res.status);
            }
            return sendJson(ctx, { id: res.id }, 201);
        }

        const revealMatch = pathname.match(/^\/api\/vault\/([^/]+)\/reveal$/);
        if (method === 'POST' && revealMatch) {
            const id = revealMatch[1];
            const body = await ctx.readBody();
            if (!(await checkCsrfIfCookieAuth(ctx, session, authMode, body, jwtSecret))) {
                return sendJson(ctx, { error: 'Invalid CSRF token.' }, 403);
            }
            const db = await ctx.getDb();
            const doc = await findOwnedVaultDoc(db, session.user.id, id);
            if (!doc) {
                return sendJson(ctx, { error: 'Vault entry not found.' }, 404);
            }
            if (doc.isLocked) {
                const validPw = await verifyUserMasterPassword(
                    db,
                    session.user.id,
                    body.masterPassword
                );
                if (!validPw) {
                    return sendJson(
                        ctx,
                        {
                            error: body.masterPassword
                                ? 'Incorrect master password.'
                                : 'Master password required to unlock this entry.',
                            requiresMasterPassword: true,
                        },
                        403
                    );
                }
            }
            const decrypted = await decryptFullVaultDoc(doc, session.user.id, session.dekBytes);
            return sendJson(ctx, decrypted, 200);
        }

        const unlockFlagMatch = pathname.match(/^\/api\/vault\/([^/]+)\/unlock-flag$/);
        if (method === 'POST' && unlockFlagMatch) {
            const id = unlockFlagMatch[1];
            const body = await ctx.readBody();
            if (!(await checkCsrfIfCookieAuth(ctx, session, authMode, body, jwtSecret))) {
                return sendJson(ctx, { error: 'Invalid CSRF token.' }, 403);
            }
            const db = await ctx.getDb();
            const doc = await findOwnedVaultDoc(db, session.user.id, id);
            if (!doc) {
                return sendJson(ctx, { error: 'Vault entry not found.' }, 404);
            }
            const validPw = await verifyUserMasterPassword(db, session.user.id, body.masterPassword);
            if (!validPw) {
                return sendJson(ctx, { error: 'Incorrect master password.' }, 403);
            }
            await setVaultItemLock(db, session.user.id, id, false);
            return sendJson(ctx, { ok: true, isLocked: false }, 200);
        }

        const itemApiMatch = pathname.match(/^\/api\/vault\/([^/]+)$/);
        if (itemApiMatch) {
            const id = itemApiMatch[1];
            const body = await ctx.readBody();
            if (!(await checkCsrfIfCookieAuth(ctx, session, authMode, body, jwtSecret))) {
                return sendJson(ctx, { error: 'Invalid CSRF token.' }, 403);
            }
            const db = await ctx.getDb();
            const doc = await findOwnedVaultDoc(db, session.user.id, id);
            if (!doc) {
                return sendJson(ctx, { error: 'Vault entry not found.' }, 404);
            }

            if (doc.isLocked) {
                const validPw = await verifyUserMasterPassword(
                    db,
                    session.user.id,
                    body.masterPassword
                );
                if (!validPw) {
                    return sendJson(
                        ctx,
                        {
                            error: body.masterPassword
                                ? 'Incorrect master password.'
                                : 'Master password required for locked entry.',
                            requiresMasterPassword: true,
                        },
                        403
                    );
                }
            }

            if (method === 'PUT') {
                const res = await updateVaultItem(db, session.user.id, session.dekBytes, id, body);
                if (!res.ok) return sendJson(ctx, { error: res.error }, res.status);
                return sendJson(ctx, { ok: true }, 200);
            }

            if (method === 'DELETE') {
                await deleteVaultItem(db, session.user.id, id);
                return sendJson(ctx, { ok: true }, 200);
            }
        }

        return sendJson(ctx, { error: 'API route not found.' }, 404);
    }

    // =========================================================================
    // Web UI Routes (HTML)
    // =========================================================================

    if (method === 'GET' && pathname === '/') {
        if (!session.authenticated) {
            return sendHtml(ctx, 'home', {
                user: null,
                csrfToken: '',
            });
        }
        if (session.locked || !session.dekBytes) {
            return sendRedirect(ctx, '/unlock');
        }
        const db = await ctx.getDb();
        let items = [];
        let error = null;
        try {
            items = await listVaultItems(db, session.user.id, session.dekBytes);
        } catch (err) {
            console.error('Error fetching vault items:', err.message);
            error = 'Unable to load vault entries right now.';
        }
        return sendHtml(ctx, 'vault', {
            user: session.user,
            items,
            error,
            success: null,
            csrfToken: session.csrfToken,
            categories: CATEGORIES,
        });
    }

    if (method === 'GET' && pathname === '/home') {
        return sendHtml(ctx, 'home', {
            user: session.authenticated && !session.locked ? session.user : null,
            csrfToken: session.authenticated && !session.locked ? session.csrfToken : '',
        });
    }

    if (method === 'GET' && pathname === '/login') {
        if (session.authenticated) {
            return sendRedirect(ctx, session.locked ? '/unlock' : '/');
        }
        const deleted = ctx.query && ctx.query.deleted === '1';
        return sendHtml(ctx, 'login', {
            error: null,
            success: deleted
                ? 'Your account and all saved passwords have been permanently deleted.'
                : null,
            form: {},
        });
    }

    if (method === 'POST' && pathname === '/login') {
        const body = await ctx.readBody();
        const db = await ctx.getDb();
        const res = await loginUser(db, jwtSecret, {
            email: body.email,
            masterPassword: body.masterPassword,
        });
        if (!res.ok) {
            return sendHtml(
                ctx,
                'login',
                {
                    error: res.error,
                    success: null,
                    form: { email: body.email || '' },
                },
                res.status
            );
        }
        return sendRedirect(ctx, '/', 303, [buildSessionCookie(res.token, ctx.isHttps)]);
    }

    if (method === 'GET' && pathname === '/register') {
        if (session.authenticated) {
            return sendRedirect(ctx, session.locked ? '/unlock' : '/');
        }
        return sendHtml(ctx, 'register', {
            error: null,
            form: {},
        });
    }

    if (method === 'POST' && pathname === '/register') {
        const body = await ctx.readBody();
        if (body.masterPassword !== body.confirmPassword) {
            return sendHtml(
                ctx,
                'register',
                {
                    error: 'Master passwords do not match.',
                    form: { name: body.name || '', email: body.email || '' },
                },
                400
            );
        }
        const db = await ctx.getDb();
        const res = await registerUser(db, jwtSecret, {
            name: body.name,
            email: body.email,
            masterPassword: body.masterPassword,
        });
        if (!res.ok) {
            return sendHtml(
                ctx,
                'register',
                {
                    error: res.error,
                    form: { name: body.name || '', email: body.email || '' },
                },
                res.status
            );
        }
        return sendRedirect(ctx, '/', 303, [buildSessionCookie(res.token, ctx.isHttps)]);
    }

    if (method === 'POST' && pathname === '/logout') {
        if (session.authenticated) {
            const body = await ctx.readBody();
            if (!(await checkCsrfIfCookieAuth(ctx, session, authMode, body, jwtSecret))) {
                return sendRedirect(ctx, '/');
            }
        }
        return sendRedirect(ctx, '/login', 303, [buildClearSessionCookie(ctx.isHttps)]);
    }

    if (!session.authenticated) {
        return sendRedirect(ctx, '/login');
    }

    if (method === 'GET' && pathname === '/unlock') {
        if (!session.locked) return sendRedirect(ctx, '/');
        return sendHtml(ctx, 'unlock', {
            user: session.user,
            csrfToken: session.csrfToken,
            error: null,
        });
    }

    if (method === 'POST' && pathname === '/unlock') {
        const body = await ctx.readBody();
        if (!(await checkCsrfIfCookieAuth(ctx, session, authMode, body, jwtSecret))) {
            return sendHtml(
                ctx,
                'unlock',
                {
                    user: session.user,
                    csrfToken: session.csrfToken,
                    error: 'Session token expired. Please try again.',
                },
                403
            );
        }
        const db = await ctx.getDb();
        const res = await unlockSession(db, jwtSecret, session.user.id, body.masterPassword);
        if (!res.ok) {
            return sendHtml(
                ctx,
                'unlock',
                {
                    user: session.user,
                    csrfToken: session.csrfToken,
                    error: res.error,
                },
                401
            );
        }
        return sendRedirect(ctx, '/', 303, [buildSessionCookie(res.token, ctx.isHttps)]);
    }

    if (method === 'POST' && pathname === '/lock') {
        const body = await ctx.readBody();
        if (!(await checkCsrfIfCookieAuth(ctx, session, authMode, body, jwtSecret))) {
            return sendRedirect(ctx, '/');
        }
        const lockedToken = await lockSession(session, jwtSecret);
        return sendRedirect(ctx, '/unlock', 303, [buildSessionCookie(lockedToken, ctx.isHttps)]);
    }

    if (session.locked || !session.dekBytes) {
        return sendRedirect(ctx, '/unlock');
    }

    // Profile & Account Settings
    if (method === 'GET' && pathname === '/profile') {
        return sendHtml(ctx, 'profile', {
            user: session.user,
            csrfToken: session.csrfToken,
            error: null,
            success: null,
            form: { name: session.user.name, email: session.user.email },
        });
    }

    if (method === 'POST' && pathname === '/profile') {
        const body = await ctx.readBody();
        if (!(await checkCsrfIfCookieAuth(ctx, session, authMode, body, jwtSecret))) {
            return sendHtml(
                ctx,
                'profile',
                {
                    user: session.user,
                    csrfToken: session.csrfToken,
                    error: 'Security token expired. Please try again.',
                    success: null,
                    form: body,
                },
                403
            );
        }
        const db = await ctx.getDb();
        const res = await updateUserProfile(db, jwtSecret, session.user.id, session.dekBytes, {
            name: body.name,
            email: body.email,
        });
        if (!res.ok) {
            return sendHtml(
                ctx,
                'profile',
                {
                    user: session.user,
                    csrfToken: session.csrfToken,
                    error: res.error,
                    success: null,
                    form: { name: body.name || '', email: body.email || '' },
                },
                res.status
            );
        }
        return sendHtml(
            ctx,
            'profile',
            {
                user: res.user,
                csrfToken: res.csrfToken,
                error: null,
                success: 'Profile saved.',
                form: { name: res.user.name, email: res.user.email },
            },
            200,
            [buildSessionCookie(res.token, ctx.isHttps)]
        );
    }

    if (method === 'POST' && pathname === '/profile/password') {
        const body = await ctx.readBody();
        if (!(await checkCsrfIfCookieAuth(ctx, session, authMode, body, jwtSecret))) {
            return sendHtml(
                ctx,
                'profile',
                {
                    user: session.user,
                    csrfToken: session.csrfToken,
                    error: 'Security token expired. Please try again.',
                    success: null,
                    form: { name: session.user.name, email: session.user.email },
                },
                403
            );
        }
        if (body.newPassword !== body.confirmPassword) {
            return sendHtml(
                ctx,
                'profile',
                {
                    user: session.user,
                    csrfToken: session.csrfToken,
                    error: 'New master passwords do not match.',
                    success: null,
                    form: { name: session.user.name, email: session.user.email },
                },
                400
            );
        }
        const db = await ctx.getDb();
        const res = await changeUserMasterPassword(db, jwtSecret, session.user.id, {
            currentPassword: body.currentPassword,
            newPassword: body.newPassword,
        });
        if (!res.ok) {
            return sendHtml(
                ctx,
                'profile',
                {
                    user: session.user,
                    csrfToken: session.csrfToken,
                    error: res.error,
                    success: null,
                    form: { name: session.user.name, email: session.user.email },
                },
                res.status
            );
        }
        return sendHtml(
            ctx,
            'profile',
            {
                user: session.user,
                csrfToken: res.csrfToken,
                error: null,
                success: 'Master password updated. Your existing entries remain encrypted.',
                form: { name: session.user.name, email: session.user.email },
            },
            200,
            [buildSessionCookie(res.token, ctx.isHttps)]
        );
    }

    if (method === 'POST' && pathname === '/profile/delete') {
        const body = await ctx.readBody();
        if (!(await checkCsrfIfCookieAuth(ctx, session, authMode, body, jwtSecret))) {
            return sendHtml(
                ctx,
                'profile',
                {
                    user: session.user,
                    csrfToken: session.csrfToken,
                    error: 'Security token expired. Please try again.',
                    success: null,
                    form: { name: session.user.name, email: session.user.email },
                },
                403
            );
        }
        const db = await ctx.getDb();
        const res = await deleteUserAccount(db, session.user.id, {
            confirmText: body.confirmText,
            masterPassword: body.masterPassword,
        });
        if (!res.ok) {
            return sendHtml(
                ctx,
                'profile',
                {
                    user: session.user,
                    csrfToken: session.csrfToken,
                    error: res.error,
                    success: null,
                    form: { name: session.user.name, email: session.user.email },
                },
                res.status
            );
        }
        return sendRedirect(ctx, '/login?deleted=1', 303, [buildClearSessionCookie(ctx.isHttps)]);
    }

    // Add entry
    if (method === 'GET' && pathname === '/add') {
        return sendHtml(ctx, 'add', {
            user: session.user,
            csrfToken: session.csrfToken,
            error: null,
            form: { isLocked: true, category: 'Login' },
            categories: CATEGORIES,
        });
    }

    if (method === 'POST' && pathname === '/add') {
        const body = await ctx.readBody();
        if (!(await checkCsrfIfCookieAuth(ctx, session, authMode, body, jwtSecret))) {
            return sendHtml(
                ctx,
                'add',
                {
                    user: session.user,
                    csrfToken: session.csrfToken,
                    error: 'Security token expired. Please submit again.',
                    form: body,
                    categories: CATEGORIES,
                },
                403
            );
        }
        const db = await ctx.getDb();
        const normalizedInput = {
            ...body,
            isLocked: Boolean(body.isLocked),
        };
        const res = await createVaultItem(db, session.user.id, session.dekBytes, normalizedInput);
        if (!res.ok) {
            return sendHtml(
                ctx,
                'add',
                {
                    user: session.user,
                    csrfToken: session.csrfToken,
                    error: res.error,
                    form: normalizedInput,
                    categories: CATEGORIES,
                },
                res.status
            );
        }
        return sendRedirect(ctx, '/');
    }

    // Lock entry quick action
    const lockItemMatch = pathname.match(/^\/vault\/([^/]+)\/lock$/);
    if (method === 'POST' && lockItemMatch) {
        const id = lockItemMatch[1];
        const body = await ctx.readBody();
        if (await checkCsrfIfCookieAuth(ctx, session, authMode, body, jwtSecret)) {
            const db = await ctx.getDb();
            await setVaultItemLock(db, session.user.id, id, true);
        }
        return sendRedirect(ctx, '/');
    }

    // Unlock locked entry before edit
    const updateUnlockMatch = pathname.match(/^\/update\/([^/]+)\/unlock$/);
    if (method === 'POST' && updateUnlockMatch) {
        const id = updateUnlockMatch[1];
        const body = await ctx.readBody();
        if (!(await checkCsrfIfCookieAuth(ctx, session, authMode, body, jwtSecret))) {
            return sendRedirect(ctx, `/update/${id}`);
        }
        const db = await ctx.getDb();
        const doc = await findOwnedVaultDoc(db, session.user.id, id);
        if (!doc) return sendRedirect(ctx, '/');

        const validPw = await verifyUserMasterPassword(db, session.user.id, body.masterPassword);
        if (!validPw) {
            const full = await decryptFullVaultDoc(doc, session.user.id, session.dekBytes);
            return sendHtml(
                ctx,
                'unlock-entry',
                {
                    user: session.user,
                    item: { _id: full._id, title: full.title },
                    csrfToken: session.csrfToken,
                    error: 'Incorrect master password.',
                },
                401
            );
        }
        const proof = await createScopedToken(
            jwtSecret,
            `edit:${session.user.id}:${id}:${session.jti}`,
            600
        );
        return sendRedirect(ctx, `/update/${id}`, 303, [
            buildEntryUnlockCookie(id, proof, ctx.isHttps),
        ]);
    }

    // Edit entry
    const updateMatch = pathname.match(/^\/update\/([^/]+)$/);
    if (updateMatch) {
        const id = updateMatch[1];
        const db = await ctx.getDb();
        const doc = await findOwnedVaultDoc(db, session.user.id, id);
        if (!doc) return sendRedirect(ctx, '/');

        const full = await decryptFullVaultDoc(doc, session.user.id, session.dekBytes);
        const editPurpose = `edit:${session.user.id}:${id}:${session.jti}`;
        const hasUnlockProof = doc.isLocked
            ? await verifyScopedToken(cookies[UNLOCK_COOKIE_NAME], jwtSecret, editPurpose)
            : true;

        if (method === 'GET') {
            if (!hasUnlockProof) {
                return sendHtml(ctx, 'unlock-entry', {
                    user: session.user,
                    item: { _id: full._id, title: full.title },
                    csrfToken: session.csrfToken,
                    error: null,
                });
            }
            return sendHtml(ctx, 'update', {
                user: session.user,
                item: full,
                csrfToken: session.csrfToken,
                error: null,
                categories: CATEGORIES,
            });
        }

        if (method === 'POST') {
            const body = await ctx.readBody();
            if (!(await checkCsrfIfCookieAuth(ctx, session, authMode, body, jwtSecret))) {
                return sendRedirect(ctx, `/update/${id}`);
            }
            if (!hasUnlockProof) {
                return sendHtml(
                    ctx,
                    'unlock-entry',
                    {
                        user: session.user,
                        item: { _id: full._id, title: full.title },
                        csrfToken: session.csrfToken,
                        error: 'Unlock session expired. Verify your master password again.',
                    },
                    403
                );
            }

            const normalizedInput = {
                ...body,
                isLocked: Boolean(body.isLocked),
            };
            const res = await updateVaultItem(
                db,
                session.user.id,
                session.dekBytes,
                id,
                normalizedInput
            );
            if (!res.ok) {
                return sendHtml(
                    ctx,
                    'update',
                    {
                        user: session.user,
                        item: { ...full, ...normalizedInput, _id: id },
                        csrfToken: session.csrfToken,
                        error: res.error,
                        categories: CATEGORIES,
                    },
                    res.status
                );
            }
            return sendRedirect(ctx, '/', 303, [
                buildClearEntryUnlockCookie(id, ctx.isHttps),
            ]);
        }
    }

    // Delete unlocked entry via POST
    const deleteMatch = pathname.match(/^\/delete\/([^/]+)$/);
    if (method === 'POST' && deleteMatch) {
        const id = deleteMatch[1];
        const body = await ctx.readBody();
        if (await checkCsrfIfCookieAuth(ctx, session, authMode, body, jwtSecret)) {
            const db = await ctx.getDb();
            const doc = await findOwnedVaultDoc(db, session.user.id, id);
            if (doc && (!doc.isLocked || (await verifyUserMasterPassword(db, session.user.id, body.masterPassword)))) {
                await deleteVaultItem(db, session.user.id, id);
            }
        }
        return sendRedirect(ctx, '/');
    }

    return ctx.text('Not Found', 404, SECURITY_HEADERS);
}

module.exports = { handleRequest, SECURITY_HEADERS };
