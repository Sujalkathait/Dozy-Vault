# Dozy Vault — Encrypted Password & Locked Link Manager

**Project Name:** **Dozy Vault**  
**Repository:** [github.com/Sujalkathait/Dozy-Vault](https://github.com/Sujalkathait/Dozy-Vault)  
**Author:** [Sujal Kathait (@Sujalkathait)](https://github.com/Sujalkathait)

**Live Demo:**
- **Cloudflare Workers:** [https://dozylist.sujalkathait.workers.dev/](https://dozylist.sujalkathait.workers.dev/)
- **Vercel:** [https://dozylist.vercel.app/](https://dozylist.vercel.app/)

A full-stack **Password & Locked Link Manager** built with **Node.js**, **Express 5**, **EJS**, **MongoDB Atlas**, **Cloudflare Workers**, and **Vercel**, featuring **JWT session authentication**, **AES-256-GCM encryption at rest**, **Master-Password-locked credentials & URLs**, and a clean monochrome interface.

---

## Features

- **JWT Authentication (`HS256`)**:
  - Account registration and login (`/register`, `/login`) issuing `HttpOnly`, `SameSite=Lax` signed JWT cookies (`vault_token`) with per-session **CSRF protection**.
  - JSON REST API under `/api/*` supporting both cookie auth and `Authorization: Bearer <token>`.
- **Vault Session Lock & Auto-Lock**:
  - Instant **Lock** (`POST /lock` / `POST /api/auth/lock`) clears the unwrapped vault key from the JWT until unlocked on `/unlock` with the Master Password.
  - Automatic browser inactivity lock after 15 minutes.
- **AES-256-GCM Encryption at Rest**:
  - Master Password verification uses **PBKDF2-SHA256** (`100,000` iterations, random 16-byte salt, constant-time compare).
  - Each user gets a random 256-bit Data Encryption Key (`DEK`) wrapped by a Master-Password-derived Key Encryption Key (`KEK`) in MongoDB (`encryptedVaultKey`) and sealed inside the active JWT (`vk`).
  - Every `title`, `username`, `password`, `link`, and `notes` field is encrypted separately with **AES-256-GCM**, unique 12-byte IVs, and field-bound AAD (`userId:field`). No plaintext credentials or URLs are saved in MongoDB.
- **Proper Locked Link Protection**:
  - Saved URLs are restricted strictly to `http://` and `https://` schemes (blocking `javascript:`, `data:`, `vbscript:`, and `file:`) and opened with `noopener,noreferrer`.
  - Locked entries (`isLocked: true`) redact passwords, full URLs/paths/query strings, and notes from the HTML dashboard and `GET /api/vault`, displaying only `Locked link · <hostname>` until verified with your Master Password.
  - Revealed secrets auto-hide after 30 seconds.
- **Password Generator & Search**:
  - Cryptographically random (`crypto.getRandomValues`) password generator, live strength indicator, instant search, and category/locked filters.
- **Dual-Runtime Architecture**:
  - Single portable Web Crypto core running identically on **Cloudflare Workers** (`src/worker.js` + precompiled EJS views) and **Node.js / Vercel** (`index.js` + Express 5).

---

## Tech Stack

- **Runtime / Edge:** [Cloudflare Workers](https://workers.cloudflare.com/) (`wrangler`) & [Node.js](https://nodejs.org/)
- **Framework:** [Express 5](https://expressjs.com/) (Node/Vercel) & Native Fetch Worker (`src/worker.js`)
- **Cryptography:** Web Crypto API (`PBKDF2-SHA256`, `AES-256-GCM`, `HMAC-SHA256` JWT)
- **Database:** [MongoDB Atlas](https://www.mongodb.com/cloud/atlas) (`mongodb` v7)
- **Templating:** [EJS](https://ejs.co/) & Precompiled Worker Views (`scripts/build-views.js`)
- **Styling:** Pure CSS3 (`public/style.css`)

---

## Project Structure

```text
Dozy-Vault/
├── lib/
│   ├── crypto.js            # Web Crypto AES-256-GCM, PBKDF2-SHA256, HS256 JWT, CSRF
│   ├── validation.js        # Email, master password, safe http/https URL & cookie helpers
│   ├── vaultService.js      # User auth, key wrapping/unwrapping, encrypted vault CRUD
│   └── appHandler.js        # Unified Web UI + REST API router (Express & Workers)
├── src/
│   ├── worker.js            # Cloudflare Workers entry point (fetch handler)
│   ├── db.js                # Per-request MongoDB Atlas helper for Workers
│   └── compiledViews.js     # Auto-generated precompiled EJS templates
├── routes/
│   └── vaultRoutes.js       # Express adapter mounting shared handler
├── scripts/
│   └── build-views.js       # Compiles views/*.ejs into src/compiledViews.js
├── views/
│   ├── navbar.ejs           # Navigation bar partial
│   ├── footer.ejs           # Attribution, GitHub repo & manage links partial
│   ├── home.ejs             # Unauthenticated overview / home page
│   ├── vault.ejs            # Encrypted vault dashboard
│   ├── add.ejs              # New encrypted entry form
│   ├── update.ejs           # Edit encrypted entry form
│   ├── unlock-entry.ejs     # Master Password gate before editing a locked entry
│   ├── login.ejs            # Sign-in page
│   ├── register.ejs         # Create vault account page
│   └── unlock.ejs           # Locked session unlock screen
├── public/
│   ├── style.css            # Monochrome stylesheet
│   └── vault.js             # Unlock modal, password generator, search/filters, auto-hide
├── tests/
│   └── vault.test.js        # Automated crypto, validation, API, and SSR integration tests
├── index.js                 # Express entry point (Node.js / Vercel)
├── db.js                    # Express MongoDB helper & index setup
├── wrangler.jsonc           # Cloudflare Workers + Static Assets config
├── vercel.json              # Vercel serverless config
├── .env.example             # Express local env template
├── .dev.vars.example        # Cloudflare local env template
└── package.json             # Scripts & dependencies
```

---

## Getting Started (Local Development)

### 1. Prerequisites
- [Node.js](https://nodejs.org/) (v18 or higher)
- [MongoDB Atlas](https://www.mongodb.com/cloud/atlas) cluster

### 2. Clone & Install
```bash
git clone https://github.com/Sujalkathait/Dozy-Vault.git
cd Dozy-Vault
npm install
```

### 3. Run Locally with Cloudflare Wrangler
Copy `.dev.vars.example` to `.dev.vars` and fill in your credentials:
```env
MONGODB_URI=mongodb+srv://<username>:<password>@<cluster>.mongodb.net/todo_database?retryWrites=true&w=majority
DATABASE_NAME=todo_database
NODE_ENV=development
JWT_SECRET=replace_with_a_64_char_random_hex_secret
```
Start the local Worker:
```bash
npm run cf:dev
```
Open **[http://127.0.0.1:8787](http://127.0.0.1:8787)**.

### 4. Run Locally with Express (Node.js)
Copy `.env.example` to `.env` and fill in your credentials:
```env
PORT=8000
MONGODB_URI=mongodb+srv://<username>:<password>@<cluster>.mongodb.net/todoApp?retryWrites=true&w=majority
DB_NAME=todoApp
JWT_SECRET=replace_with_a_64_char_random_hex_secret
```
Start the Express server:
```bash
npm run dev
```
Open **[http://localhost:8000](http://localhost:8000)**.

### 5. Run Automated Tests & Build Check
```bash
npm test
npm run cf:check
```

---

## Routes & API Endpoints

### Web UI Routes
| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/` | Home overview (signed out) or encrypted Vault dashboard (signed in) |
| `GET` | `/home` | Project overview & security summary |
| `GET` / `POST` | `/register` | Create an encrypted vault account |
| `GET` / `POST` | `/login` | Sign in and set `HttpOnly` JWT cookie |
| `GET` / `POST` | `/unlock` | Re-enter Master Password to unlock a locked vault session |
| `POST` | `/lock` | Clear decryption key from active JWT and lock the vault |
| `POST` | `/logout` | Clear session cookie and sign out |
| `GET` / `POST` | `/add` | Save a new encrypted password & locked link |
| `GET` / `POST` | `/update/:id` | Edit entry (requires `/update/:id/unlock` gate if entry is locked) |
| `POST` | `/vault/:id/lock` | Lock an unlocked vault entry |
| `POST` | `/delete/:id` | Delete an entry (requires Master Password if locked) |

### JSON REST API
| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Service health check |
| `POST` | `/api/auth/register` | Register account and return `{ token, user }` |
| `POST` | `/api/auth/login` | Authenticate and return `{ token, user }` |
| `GET` | `/api/auth/me` | Inspect authenticated JWT user & lock state |
| `POST` | `/api/auth/lock` | Lock active vault session and return locked JWT |
| `POST` | `/api/auth/unlock` | Verify Master Password and return unlocked JWT |
| `GET` | `/api/vault` | List decrypted metadata (passwords, locked links & notes redacted) |
| `POST` | `/api/vault` | Create an encrypted vault entry |
| `POST` | `/api/vault/:id/reveal` | Decrypt `{ username, password, link, notes }` (`masterPassword` required when locked) |
| `POST` | `/api/vault/:id/unlock-flag` | Verify Master Password and remove entry lock |
| `PUT` / `DELETE` | `/api/vault/:id` | Update or delete an entry (`masterPassword` required when locked) |

---

## Deployment

### Option 1: Deploy to Cloudflare Workers (`dozylist.sujalkathait.workers.dev`)
1. Authenticate Wrangler:
   ```bash
   npx wrangler login
   ```
2. Set required secrets:
   ```bash
   npx wrangler secret put MONGODB_URI
   npx wrangler secret put JWT_SECRET
   ```
3. Build views and deploy:
   ```bash
   npm run cf:deploy
   ```

### Option 2: Deploy to Vercel (`dozylist.vercel.app`)
1. Push your code to GitHub (`git push origin main`).
2. Import `Sujalkathait/Dozy-Vault` on [vercel.com/new](https://vercel.com/new).
3. Add Environment Variables:
   - `MONGODB_URI`: Your MongoDB Atlas connection string
   - `DB_NAME`: `todoApp`
   - `JWT_SECRET`: Strong random secret (at least 16 characters; 64-char hex recommended)
4. Deploy (`vercel.json` routes traffic to `index.js`).

---

## Author

- **Sujal Kathait** — [@Sujalkathait](https://github.com/Sujalkathait)

## License

ISC License
