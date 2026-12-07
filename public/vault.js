(function () {
    'use strict';

    const DEFAULT_REVEAL_SECONDS = 30;
    const AUTO_LOCK_MS = 15 * 60 * 1000;

    const UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
    const LOWER = 'abcdefghijkmnopqrstuvwxyz';
    const DIGITS = '23456789';
    const SYMBOLS = '!@#$%^&*()-_=+[]{}';

    function secureRandomInt(max) {
        if (!window.crypto || !window.crypto.getRandomValues) {
            return Math.floor(Math.random() * max);
        }
        const limit = Math.floor(0x100000000 / max) * max;
        const buf = new Uint32Array(1);
        let val;
        do {
            window.crypto.getRandomValues(buf);
            val = buf[0];
        } while (val >= limit);
        return val % max;
    }

    function generatePassword(length = 20, opts = { upper: true, lower: true, digits: true, symbols: true }) {
        const pools = [];
        if (opts.upper) pools.push(UPPER);
        if (opts.lower) pools.push(LOWER);
        if (opts.digits) pools.push(DIGITS);
        if (opts.symbols) pools.push(SYMBOLS);
        if (pools.length === 0) pools.push(LOWER, DIGITS);

        const combined = pools.join('');
        const chars = [];
        for (const pool of pools) {
            chars.push(pool[secureRandomInt(pool.length)]);
        }
        while (chars.length < length) {
            chars.push(combined[secureRandomInt(combined.length)]);
        }
        for (let i = chars.length - 1; i > 0; i--) {
            const j = secureRandomInt(i + 1);
            const tmp = chars[i];
            chars[i] = chars[j];
            chars[j] = tmp;
        }
        return chars.join('');
    }

    function scorePassword(pw) {
        if (!pw) return { pct: 0, label: 'Enter a password', cls: '' };
        let score = 0;
        if (pw.length >= 8) score += 1;
        if (pw.length >= 12) score += 1;
        if (pw.length >= 16) score += 1;
        if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) score += 1;
        if (/\d/.test(pw)) score += 1;
        if (/[^A-Za-z0-9]/.test(pw)) score += 1;

        if (score <= 2) return { pct: 25, label: 'Weak — add length and variety', cls: 'is-weak' };
        if (score <= 3) return { pct: 50, label: 'Fair — consider adding symbols', cls: 'is-fair' };
        if (score <= 4) return { pct: 75, label: 'Strong', cls: 'is-good' };
        return { pct: 100, label: 'Very strong', cls: 'is-strong' };
    }

    function updateStrengthMeter(input) {
        const targetId = input.getAttribute('data-strength-target');
        if (!targetId) return;
        const container = document.getElementById(targetId);
        if (!container) return;
        const bar = container.querySelector('.strength-bar');
        const label = container.querySelector('.strength-label');
        const res = scorePassword(input.value);
        container.classList.remove('is-weak', 'is-fair', 'is-good', 'is-strong');
        if (res.cls) container.classList.add(res.cls);
        if (bar) bar.style.width = `${res.pct}%`;
        if (label) label.textContent = res.label;
    }

    // Bind password show/hide toggles
    document.querySelectorAll('[data-toggle-password]').forEach((btn) => {
        btn.addEventListener('click', () => {
            const targetId = btn.getAttribute('data-toggle-password');
            const input = document.getElementById(targetId);
            if (!input) return;
            const showing = input.type === 'text';
            input.type = showing ? 'password' : 'text';
            btn.textContent = showing ? 'Show' : 'Hide';
        });
    });

    // Bind strength meters
    document.querySelectorAll('[data-strength-target]').forEach((input) => {
        updateStrengthMeter(input);
        input.addEventListener('input', () => updateStrengthMeter(input));
    });

    // Bind inline form password generator button (/add and /update)
    document.querySelectorAll('[data-generate-into]').forEach((btn) => {
        btn.addEventListener('click', () => {
            const targetId = btn.getAttribute('data-generate-into');
            const input = document.getElementById(targetId);
            if (!input) return;
            input.value = generatePassword(20);
            input.type = 'text';
            const toggle = document.querySelector(`[data-toggle-password="${targetId}"]`);
            if (toggle) toggle.textContent = 'Hide';
            updateStrengthMeter(input);
            input.focus();
        });
    });

    // Toast notification helper
    const toastEl = document.getElementById('vault-toast');
    let toastTimeout = null;
    function showToast(message) {
        if (!toastEl) return;
        toastEl.textContent = message;
        toastEl.hidden = false;
        clearTimeout(toastTimeout);
        toastTimeout = setTimeout(() => {
            toastEl.hidden = true;
        }, 2800);
    }

    async function copyToClipboard(text, label) {
        if (!text) {
            showToast(`No ${label.toLowerCase()} to copy`);
            return false;
        }
        try {
            await navigator.clipboard.writeText(text);
            showToast(`${label} copied to clipboard`);
            return true;
        } catch {
            showToast('Clipboard permission blocked by browser');
            return false;
        }
    }

    // Home page interactive unlock demo
    const demoForm = document.getElementById('demo-unlock-form');
    if (demoForm) {
        const demoInput = document.getElementById('demo-pw-input');
        const demoUser = document.getElementById('demo-user');
        const demoPass = document.getElementById('demo-pass');
        const demoLink = document.getElementById('demo-link');
        const demoUnlockBtn = document.getElementById('demo-unlock-btn');
        const demoLockBtn = document.getElementById('demo-lock-btn');
        const demoFeedback = document.getElementById('demo-feedback');
        let demoTimer = null;

        function lockDemo() {
            clearInterval(demoTimer);
            if (demoUser) demoUser.textContent = 'al***@example.com';
            if (demoPass) {
                demoPass.textContent = '••••••••••••';
                demoPass.classList.add('secret-mask');
            }
            if (demoLink) {
                demoLink.textContent = 'Locked link · github.com';
                demoLink.classList.add('link-mask');
            }
            if (demoUnlockBtn) demoUnlockBtn.hidden = false;
            if (demoLockBtn) demoLockBtn.hidden = true;
            if (demoInput) demoInput.value = '';
            if (demoFeedback) demoFeedback.textContent = 'Locked again. Password and full link are hidden.';
        }

        demoForm.addEventListener('submit', (e) => {
            e.preventDefault();
            const val = (demoInput ? demoInput.value : '').trim();
            if (val !== 'demo1234') {
                if (demoFeedback) demoFeedback.textContent = 'Incorrect demo password. Type demo1234 to unlock.';
                return;
            }
            if (demoUser) demoUser.textContent = 'alex@example.com';
            if (demoPass) {
                demoPass.textContent = 'Dozy!Demo#2026';
                demoPass.classList.remove('secret-mask');
            }
            if (demoLink) {
                demoLink.textContent = 'https://github.com/login';
                demoLink.classList.remove('link-mask');
            }
            if (demoUnlockBtn) demoUnlockBtn.hidden = true;
            if (demoLockBtn) demoLockBtn.hidden = false;

            let left = DEFAULT_REVEAL_SECONDS;
            if (demoFeedback) demoFeedback.textContent = `Unlocked. Auto-locking in ${left}s.`;
            clearInterval(demoTimer);
            demoTimer = setInterval(() => {
                left -= 1;
                if (left <= 0) {
                    lockDemo();
                } else if (demoFeedback) {
                    demoFeedback.textContent = `Unlocked. Auto-locking in ${left}s.`;
                }
            }, 1000);
        });

        if (demoLockBtn) {
            demoLockBtn.addEventListener('click', lockDemo);
        }
    }

    // Dashboard-specific behaviors
    const mainEl = document.querySelector('main[data-vault-dashboard="true"]');
    if (!mainEl) return;

    const csrfToken = mainEl.getAttribute('data-csrf') || '';
    const vaultList = document.getElementById('vault-list');
    const searchInput = document.getElementById('vault-search');
    const filterPills = document.querySelectorAll('.filter-pill');
    const filterEmptyEl = document.getElementById('filter-empty-state');

    let activeFilter = 'all';
    function applyFilters() {
        if (!vaultList) return;
        const q = (searchInput ? searchInput.value : '').trim().toLowerCase();
        const rows = vaultList.querySelectorAll('.vault-row');
        let visibleCount = 0;

        rows.forEach((row) => {
            const searchHaystack = row.getAttribute('data-search') || '';
            const isLocked = row.getAttribute('data-locked') === 'true';
            const hasLink = row.getAttribute('data-has-link') === 'true';
            const category = row.getAttribute('data-category') || '';

            let filterMatch = true;
            if (activeFilter === 'locked') filterMatch = isLocked;
            else if (activeFilter === 'links') filterMatch = hasLink;
            else if (activeFilter.startsWith('cat:')) {
                filterMatch = category === activeFilter.slice(4);
            }

            const queryMatch = !q || searchHaystack.includes(q);
            const show = filterMatch && queryMatch;
            row.style.display = show ? '' : 'none';
            if (show) visibleCount += 1;
        });

        if (filterEmptyEl) {
            filterEmptyEl.hidden = visibleCount > 0;
        }
    }

    if (searchInput) {
        searchInput.addEventListener('input', applyFilters);
    }
    filterPills.forEach((pill) => {
        pill.addEventListener('click', () => {
            filterPills.forEach((p) => p.classList.remove('is-active'));
            pill.classList.add('is-active');
            activeFilter = pill.getAttribute('data-filter') || 'all';
            applyFilters();
        });
    });

    // Revealed state & auto-hide cache per item
    const revealedCache = new Map();
    const rowTimers = new Map();

    function hideRowSecrets(row) {
        const id = row.getAttribute('data-id');
        const isLocked = row.getAttribute('data-locked') === 'true';
        const timerInfo = rowTimers.get(id);
        if (timerInfo) {
            clearInterval(timerInfo.intervalId);
            rowTimers.delete(id);
        }

        const cached = revealedCache.get(id);
        revealedCache.delete(id);

        const pwEl = row.querySelector('[data-role="password-display"]');
        if (pwEl) {
            pwEl.textContent = '••••••••••••';
            pwEl.classList.add('secret-mask');
        }
        const pwBtn = row.querySelector('[data-vault-action="reveal-password"]');
        if (pwBtn) pwBtn.textContent = 'Reveal';

        const linkEl = row.querySelector('[data-role="link-display"]');
        if (linkEl && cached && cached.originalLinkLabel) {
            linkEl.textContent = cached.originalLinkLabel;
            linkEl.classList.add('link-mask');
        }
        const linkBtn = row.querySelector('[data-vault-action="reveal-link"]');
        if (linkBtn) linkBtn.textContent = 'Reveal';

        if (isLocked) {
            const userEl = row.querySelector('[data-role="username-display"]');
            if (userEl && cached && cached.originalUserLabel) {
                userEl.textContent = cached.originalUserLabel;
            }
            const notesEl = row.querySelector('[data-role="notes-display"]');
            if (notesEl && cached && cached.originalNotesHtml !== undefined) {
                notesEl.className = 'vault-notes-locked';
                notesEl.innerHTML = '<span>Encrypted notes locked</span> <button type="button" class="mini-btn" data-vault-action="reveal-notes">Unlock notes</button>';
            }
        }

        const timerEl = row.querySelector('[data-role="reveal-timer"]');
        if (timerEl) {
            timerEl.hidden = true;
            timerEl.textContent = '';
        }
    }

    function ensureRowOriginalLabels(row) {
        const id = row.getAttribute('data-id');
        let cached = revealedCache.get(id) || {};
        if (!cached.originalLinkLabel) {
            const linkEl = row.querySelector('[data-role="link-display"]');
            if (linkEl) cached.originalLinkLabel = linkEl.textContent;
        }
        if (!cached.originalUserLabel) {
            const userEl = row.querySelector('[data-role="username-display"]');
            if (userEl) cached.originalUserLabel = userEl.textContent;
        }
        const notesEl = row.querySelector('[data-role="notes-display"]');
        if (notesEl && cached.originalNotesHtml === undefined) {
            cached.originalNotesHtml = true;
        }
        revealedCache.set(id, cached);
        return cached;
    }

    function startAutoHideTimer(row) {
        const id = row.getAttribute('data-id');
        const existing = rowTimers.get(id);
        if (existing) clearInterval(existing.intervalId);

        let secondsLeft = DEFAULT_REVEAL_SECONDS;
        const timerEl = row.querySelector('[data-role="reveal-timer"]');

        function renderTimer() {
            if (!timerEl) return;
            timerEl.hidden = false;
            timerEl.innerHTML = `Auto-hiding in ${secondsLeft}s · <button type="button" class="inline-link-btn" data-vault-action="hide-now">Hide now</button>`;
        }

        renderTimer();
        const intervalId = setInterval(() => {
            secondsLeft -= 1;
            if (secondsLeft <= 0) {
                hideRowSecrets(row);
                showToast('Revealed credentials hidden');
            } else {
                renderTimer();
            }
        }, 1000);

        rowTimers.set(id, { intervalId });
    }

    async function fetchReveal(id, masterPassword = null) {
        const res = await fetch(`/api/vault/${encodeURIComponent(id)}/reveal`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-CSRF-Token': csrfToken,
            },
            body: JSON.stringify(masterPassword ? { masterPassword } : {}),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
            const err = new Error(data.error || 'Failed to unlock entry.');
            err.requiresMasterPassword = Boolean(data.requiresMasterPassword);
            err.status = res.status;
            throw err;
        }
        return data;
    }

    // Master password unlock modal
    const unlockModal = document.getElementById('unlock-modal');
    const unlockTitle = document.getElementById('unlock-modal-title');
    const unlockCopy = document.getElementById('unlock-modal-copy');
    const unlockError = document.getElementById('unlock-modal-error');
    const unlockForm = document.getElementById('unlock-modal-form');
    const unlockInput = document.getElementById('unlock-master-password');
    const unlockSubmit = document.getElementById('unlock-modal-submit');

    let pendingModalHandler = null;

    function openUnlockModal({ title, copy, submitLabel, onSubmit }) {
        if (!unlockModal) return;
        unlockTitle.textContent = title || 'Unlock protected entry';
        unlockCopy.textContent = copy || 'Enter your Master Password to continue.';
        unlockSubmit.textContent = submitLabel || 'Unlock';
        unlockError.hidden = true;
        unlockError.textContent = '';
        unlockInput.value = '';
        pendingModalHandler = onSubmit;
        unlockModal.hidden = false;
        setTimeout(() => unlockInput.focus(), 20);
    }

    function closeUnlockModal() {
        if (!unlockModal) return;
        unlockModal.hidden = true;
        unlockInput.value = '';
        unlockError.hidden = true;
        pendingModalHandler = null;
    }

    ['unlock-modal-close', 'unlock-modal-cancel'].forEach((id) => {
        const el = document.getElementById(id);
        if (el) el.addEventListener('click', closeUnlockModal);
    });
    if (unlockModal) {
        unlockModal.addEventListener('click', (e) => {
            if (e.target === unlockModal) closeUnlockModal();
        });
    }

    if (unlockForm) {
        unlockForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            if (!pendingModalHandler) return;
            const pw = unlockInput.value;
            if (!pw) return;
            unlockSubmit.disabled = true;
            unlockError.hidden = true;
            try {
                await pendingModalHandler(pw);
                closeUnlockModal();
            } catch (err) {
                unlockError.textContent = err.message || 'Incorrect master password.';
                unlockError.hidden = false;
                unlockInput.select();
            } finally {
                unlockSubmit.disabled = false;
            }
        });
    }

    function submitPostForm(actionUrl, fields) {
        const form = document.createElement('form');
        form.method = 'POST';
        form.action = actionUrl;
        form.style.display = 'none';
        for (const [k, v] of Object.entries(fields)) {
            const input = document.createElement('input');
            input.type = 'hidden';
            input.name = k;
            input.value = v;
            form.appendChild(input);
        }
        document.body.appendChild(form);
        form.submit();
    }

    function applyRevealActionToRow(row, action, data) {
        const id = row.getAttribute('data-id');
        const original = ensureRowOriginalLabels(row);
        revealedCache.set(id, { ...original, ...data });

        const pwEl = row.querySelector('[data-role="password-display"]');
        const linkEl = row.querySelector('[data-role="link-display"]');
        const userEl = row.querySelector('[data-role="username-display"]');
        const notesEl = row.querySelector('[data-role="notes-display"]');

        if (userEl && data.username) {
            userEl.textContent = data.username;
        }

        if (action === 'reveal-password') {
            if (pwEl) {
                pwEl.textContent = data.password || '';
                pwEl.classList.remove('secret-mask');
            }
            const btn = row.querySelector('[data-vault-action="reveal-password"]');
            if (btn) btn.textContent = 'Hide';
            startAutoHideTimer(row);
        } else if (action === 'copy-password') {
            copyToClipboard(data.password, 'Password');
            if (row.getAttribute('data-locked') === 'true') startAutoHideTimer(row);
        } else if (action === 'copy-username') {
            copyToClipboard(data.username, 'Username');
        } else if (action === 'reveal-link') {
            if (linkEl && data.link) {
                linkEl.textContent = data.link;
                linkEl.classList.remove('link-mask');
            }
            const btn = row.querySelector('[data-vault-action="reveal-link"]');
            if (btn) btn.textContent = 'Hide';
            startAutoHideTimer(row);
        } else if (action === 'copy-link') {
            copyToClipboard(data.link, 'Link');
            if (row.getAttribute('data-locked') === 'true') startAutoHideTimer(row);
        } else if (action === 'open-link') {
            if (data.link && /^https?:\/\//i.test(data.link)) {
                window.open(data.link, '_blank', 'noopener,noreferrer');
                if (row.getAttribute('data-locked') === 'true') startAutoHideTimer(row);
            } else {
                showToast('Blocked unsafe link protocol');
            }
        } else if (action === 'reveal-notes') {
            if (notesEl) {
                notesEl.className = 'vault-notes';
                notesEl.textContent = data.notes || '';
            }
            startAutoHideTimer(row);
        }
    }

    if (vaultList) {
        vaultList.addEventListener('click', async (e) => {
            const btn = e.target.closest('[data-vault-action]');
            if (!btn) return;
            const row = btn.closest('.vault-row');
            if (!row) return;

            const action = btn.getAttribute('data-vault-action');
            const id = row.getAttribute('data-id');
            const title = row.getAttribute('data-title') || 'entry';
            const isLocked = row.getAttribute('data-locked') === 'true';

            if (action === 'hide-now') {
                hideRowSecrets(row);
                return;
            }

            // Toggle hide if already revealed
            if (action === 'reveal-password') {
                const pwEl = row.querySelector('[data-role="password-display"]');
                if (pwEl && !pwEl.classList.contains('secret-mask')) {
                    pwEl.textContent = '••••••••••••';
                    pwEl.classList.add('secret-mask');
                    btn.textContent = 'Reveal';
                    return;
                }
            }
            if (action === 'reveal-link') {
                const linkEl = row.querySelector('[data-role="link-display"]');
                const cached = revealedCache.get(id);
                if (linkEl && !linkEl.classList.contains('link-mask') && cached && cached.originalLinkLabel) {
                    linkEl.textContent = cached.originalLinkLabel;
                    linkEl.classList.add('link-mask');
                    btn.textContent = 'Reveal';
                    return;
                }
            }

            if (action === 'unlock-entry-flag') {
                openUnlockModal({
                    title: `Unlock "${title}"`,
                    copy: 'Enter your Master Password to remove entry-level locking on this credential and link.',
                    submitLabel: 'Remove lock',
                    onSubmit: async (masterPassword) => {
                        const res = await fetch(`/api/vault/${encodeURIComponent(id)}/unlock-flag`, {
                            method: 'POST',
                            headers: {
                                'Content-Type': 'application/json',
                                'X-CSRF-Token': csrfToken,
                            },
                            body: JSON.stringify({ masterPassword }),
                        });
                        const data = await res.json().catch(() => ({}));
                        if (!res.ok) throw new Error(data.error || 'Incorrect master password.');
                        window.location.reload();
                    },
                });
                return;
            }

            if (action === 'delete-entry') {
                if (isLocked) {
                    openUnlockModal({
                        title: `Delete locked entry "${title}"`,
                        copy: 'This entry is locked. Enter your Master Password to permanently delete it.',
                        submitLabel: 'Delete entry',
                        onSubmit: async (masterPassword) => {
                            const res = await fetch(`/api/vault/${encodeURIComponent(id)}`, {
                                method: 'DELETE',
                                headers: {
                                    'Content-Type': 'application/json',
                                    'X-CSRF-Token': csrfToken,
                                },
                                body: JSON.stringify({ masterPassword }),
                            });
                            const data = await res.json().catch(() => ({}));
                            if (!res.ok) throw new Error(data.error || 'Incorrect master password.');
                            window.location.reload();
                        },
                    });
                } else if (window.confirm(`Delete "${title}" from your vault?`)) {
                    submitPostForm(`/delete/${encodeURIComponent(id)}`, { _csrf: csrfToken });
                }
                return;
            }

            const cached = revealedCache.get(id);
            if (cached && cached.password !== undefined) {
                applyRevealActionToRow(row, action, cached);
                return;
            }

            if (isLocked) {
                const actionLabels = {
                    'reveal-password': 'show this password',
                    'copy-password': 'copy this password',
                    'copy-username': 'copy this username',
                    'reveal-link': 'show this link',
                    'copy-link': 'copy this link',
                    'open-link': 'open this locked link',
                    'reveal-notes': 'view the notes',
                };
                openUnlockModal({
                    title: `Unlock "${title}"`,
                    copy: `Type your master password to ${actionLabels[action] || 'unlock this entry'}.`,
                    submitLabel: action === 'open-link' ? 'Unlock & Open' : 'Unlock',
                    onSubmit: async (masterPassword) => {
                        const data = await fetchReveal(id, masterPassword);
                        applyRevealActionToRow(row, action, data);
                    },
                });
                return;
            }

            try {
                const data = await fetchReveal(id);
                applyRevealActionToRow(row, action, data);
            } catch (err) {
                if (err.status === 401) {
                    window.location.href = '/login';
                } else {
                    showToast(err.message || 'Unable to decrypt entry');
                }
            }
        });
    }

    // Password Generator Modal
    const genModal = document.getElementById('generator-modal');
    const genOpenBtn = document.getElementById('open-generator-btn');
    const genOutput = document.getElementById('modal-generated-pw');
    const genLength = document.getElementById('modal-pw-length');
    const genLengthVal = document.getElementById('modal-pw-length-val');
    const genUpper = document.getElementById('modal-pw-upper');
    const genLower = document.getElementById('modal-pw-lower');
    const genDigits = document.getElementById('modal-pw-digits');
    const genSymbols = document.getElementById('modal-pw-symbols');

    function refreshModalGenerator() {
        if (!genOutput || !genLength) return;
        const len = Number(genLength.value) || 20;
        if (genLengthVal) genLengthVal.textContent = String(len);
        genOutput.textContent = generatePassword(len, {
            upper: genUpper ? genUpper.checked : true,
            lower: genLower ? genLower.checked : true,
            digits: genDigits ? genDigits.checked : true,
            symbols: genSymbols ? genSymbols.checked : true,
        });
    }

    if (genOpenBtn && genModal) {
        genOpenBtn.addEventListener('click', () => {
            refreshModalGenerator();
            genModal.hidden = false;
        });
        const closeGen = document.getElementById('generator-modal-close');
        if (closeGen) closeGen.addEventListener('click', () => { genModal.hidden = true; });
        genModal.addEventListener('click', (e) => {
            if (e.target === genModal) genModal.hidden = true;
        });
        [genLength, genUpper, genLower, genDigits, genSymbols].forEach((el) => {
            if (el) el.addEventListener('input', refreshModalGenerator);
        });
        const regenBtn = document.getElementById('modal-pw-regen');
        if (regenBtn) regenBtn.addEventListener('click', refreshModalGenerator);
        const copyGenBtn = document.getElementById('modal-pw-copy');
        if (copyGenBtn) {
            copyGenBtn.addEventListener('click', () => {
                copyToClipboard(genOutput ? genOutput.textContent : '', 'Generated password');
            });
        }
    }

    // Escape closes active modals
    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') {
            if (unlockModal && !unlockModal.hidden) closeUnlockModal();
            if (genModal && !genModal.hidden) genModal.hidden = true;
        }
    });

    // Inactivity auto-lock after 15 minutes
    let idleTimer;
    function resetIdleTimer() {
        clearTimeout(idleTimer);
        idleTimer = setTimeout(() => {
            submitPostForm('/lock', { _csrf: csrfToken });
        }, AUTO_LOCK_MS);
    }
    ['mousemove', 'keydown', 'click', 'scroll'].forEach((evt) => {
        window.addEventListener(evt, resetIdleTimer, { passive: true });
    });
    resetIdleTimer();
})();
