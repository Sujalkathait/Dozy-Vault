import { withDatabase } from './db.js';
import { views } from './compiledViews.js';
import { handleRequest } from '../lib/appHandler.js';
import { parseCookies } from '../lib/validation.js';

function makeHeaders(extraHeaders = {}, cookies = []) {
    const headers = new Headers();
    for (const [k, v] of Object.entries(extraHeaders)) {
        headers.set(k, v);
    }
    for (const c of cookies) {
        headers.append('Set-Cookie', c);
    }
    return headers;
}

async function parseWorkerBody(request) {
    const contentType = (request.headers.get('content-type') || '').toLowerCase();
    try {
        if (contentType.includes('application/json')) {
            return (await request.json()) || {};
        }
        if (
            contentType.includes('application/x-www-form-urlencoded') ||
            contentType.includes('multipart/form-data')
        ) {
            const formData = await request.formData();
            const out = {};
            for (const [k, v] of formData.entries()) {
                out[k] = typeof v === 'string' ? v : '';
            }
            return out;
        }
        const raw = await request.text();
        if (!raw) return {};
        try {
            return JSON.parse(raw);
        } catch {
            return Object.fromEntries(new URLSearchParams(raw).entries());
        }
    } catch {
        return {};
    }
}

export default {
    async fetch(request, env, ctx) {
        const url = new URL(request.url);
        const isHttps =
            url.protocol === 'https:' ||
            (request.headers.get('x-forwarded-proto') || '').split(',')[0].trim() === 'https';

        let cachedBody = null;

        const runWithDb = async (fn) => {
            return withDatabase(env, ctx, fn);
        };

        // For requests needing DB multiple times inside a single route, open once lazily
        let activeDbPromise = null;

        // To preserve Cloudflare Workers per-request client lifecycle cleanly:
        // wrap the entire handleRequest inside withDatabase ONLY if DB is accessed,
        // or use withDatabase directly per request?
        // Actually, opening inside a single withDatabase wrapper on demand OR wrapping non-static requests is super clean!
        // Wait: static assets are handled by Wrangler ASSETS binding before worker runs, and GET /login /register /add don't even touch DB!
        // Let's keep lazy DB: if ctx.getDb() is called, we run inside a single connection or let's wrap handleRequest in withDatabase for routes that need DB, OR use a single withDatabase block around handleRequest?
        // Wait: GET /login doesn't need DB latency, while POST /login, GET /, etc. do.
        // Let's check: in lib/appHandler.js, every route awaits ctx.getDb() at most once! Except check: does any route call ctx.getDb() twice?
        // Let's check lib/appHandler.js! Each route calls `const db = await ctx.getDb();` ONCE and passes `db` to helpers!
        // Wait: if we instead acquire a client cleanly inside `withDatabase`, notice `withDatabase` closes the client when `fn(db)` finishes! If `getDb()` returned `db` from inside `withDatabase(env, ctx, (db) => db)`, `withDatabase` would immediately close the client BEFORE the caller used `db`!!
        // GREAT CATCH!! Look at src/db.js: `withDatabase` uses `try { ... return await fn(db); } finally { client.close() }`!
        // So in src/worker.js, we MUST run `handleRequest` INSIDE `withDatabase` when DB is needed (or manage client lifecycle cleanly at the outer boundary of fetch)!

        const hasAuthToken = Boolean(
            request.headers.get('authorization') ||
                parseCookies(request.headers.get('cookie')).vault_token
        );

        const needsDb = !(
            request.method === 'GET' &&
            (url.pathname === '/api/health' ||
                url.pathname === '/home' ||
                (url.pathname === '/' && !hasAuthToken) ||
                url.pathname === '/login' ||
                url.pathname === '/register' ||
                url.pathname === '/add' ||
                url.pathname === '/unlock')
        );

        const execute = async (dbInstance) => {
            const reqCtx = {
                method: request.method,
                pathname: url.pathname,
                query: Object.fromEntries(url.searchParams.entries()),
                isHttps,
                env,
                getHeader(name) {
                    return request.headers.get(name) || '';
                },
                async getDb() {
                    if (dbInstance) return dbInstance;
                    throw new Error('Database not initialized for this route.');
                },
                async readBody() {
                    if (cachedBody === null) {
                        cachedBody = await parseWorkerBody(request);
                    }
                    return cachedBody;
                },
                renderHtml(viewName, locals, status, extraHeaders, cookies) {
                    const renderer = views[viewName];
                    if (!renderer) {
                        return new Response(`View not found: ${viewName}`, { status: 500 });
                    }
                    const html = renderer(locals);
                    const headers = makeHeaders(extraHeaders, cookies);
                    headers.set('Content-Type', 'text/html; charset=utf-8');
                    return new Response(html, { status, headers });
                },
                redirect(location, status, extraHeaders, cookies) {
                    const headers = makeHeaders(extraHeaders, cookies);
                    headers.set('Location', new URL(location, request.url).toString());
                    return new Response(null, { status, headers });
                },
                json(payload, status, extraHeaders, cookies) {
                    const headers = makeHeaders(extraHeaders, cookies);
                    headers.set('Content-Type', 'application/json; charset=utf-8');
                    return new Response(JSON.stringify(payload), { status, headers });
                },
                text(body, status, extraHeaders, cookies) {
                    const headers = makeHeaders(extraHeaders, cookies);
                    headers.set('Content-Type', 'text/plain; charset=utf-8');
                    return new Response(body, { status, headers });
                },
            };

            return handleRequest(reqCtx);
        };

        try {
            if (needsDb) {
                return await withDatabase(env, ctx, async (db) => execute(db));
            }
            return await execute(null);
        } catch (err) {
            console.error('Worker request error:', err);
            if (url.pathname.startsWith('/api/')) {
                return new Response(JSON.stringify({ error: 'Internal Server Error' }), {
                    status: 500,
                    headers: { 'Content-Type': 'application/json; charset=utf-8' },
                });
            }
            return new Response('Internal Server Error', { status: 500 });
        }
    },
};
