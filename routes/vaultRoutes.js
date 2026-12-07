const express = require('express');
const router = express.Router();
const { getDb, connectDB } = require('../db');
const { handleRequest } = require('../lib/appHandler');

function applyHeaders(res, headers, cookies) {
    if (headers) {
        for (const [key, value] of Object.entries(headers)) {
            res.setHeader(key, value);
        }
    }
    if (cookies && cookies.length > 0) {
        for (const c of cookies) {
            res.append('Set-Cookie', c);
        }
    }
}

router.use(async (req, res, next) => {
    try {
        const isHttps =
            req.secure ||
            (req.headers['x-forwarded-proto'] || '').split(',')[0].trim() === 'https';

        const ctx = {
            method: req.method,
            pathname: req.path,
            query: req.query || {},
            isHttps,
            env: process.env,
            getHeader(name) {
                return req.get(name) || '';
            },
            async getDb() {
                return getDb() || (await connectDB());
            },
            async readBody() {
                return req.body && typeof req.body === 'object' ? req.body : {};
            },
            renderHtml(viewName, locals, status, headers, cookies) {
                applyHeaders(res, headers, cookies);
                return res.status(status).render(viewName, locals);
            },
            redirect(location, status, headers, cookies) {
                applyHeaders(res, headers, cookies);
                return res.redirect(status, location);
            },
            json(payload, status, headers, cookies) {
                applyHeaders(res, headers, cookies);
                return res.status(status).json(payload);
            },
            text(body, status, headers, cookies) {
                applyHeaders(res, headers, cookies);
                return res.status(status).type('text/plain').send(body);
            },
        };

        await handleRequest(ctx);
    } catch (err) {
        next(err);
    }
});

module.exports = router;
