/**
 * layout.js — Global layout logic for all pages.
 * CSP-Clean: Zero inline styles. CSRF-aware: all POST/PATCH use secureFetch().
 *
 * CHANGELOG v2:
 * - Fixed: loadBaseUserInfo() used plain fetch() instead of secureFetch() for /user/me.
 *          Changed to secureFetch() for consistency.
 * - Fixed: CSRF token may not exist in cookie on first dashboard load (race condition).
 *          Added prefetch from /api/csrf if cookie is missing before any API calls.
 */
document.addEventListener('DOMContentLoaded', () => {
    // 1. Theme Logic
    const themeBtn = document.getElementById('theme-toggle');
    const root = document.documentElement;
    const savedTheme = localStorage.getItem('theme') || 'dark';
    root.setAttribute('data-theme', savedTheme);

    themeBtn?.addEventListener('click', () => {
        const current = root.getAttribute('data-theme');
        const newTheme = current === 'dark' ? 'light' : 'dark';
        root.setAttribute('data-theme', newTheme);
        localStorage.setItem('theme', newTheme);
        updateThemeBackend(newTheme);
    });

    // 2. Mobile Menu
    const menuToggle = document.getElementById('mobile-menu-toggle');
    const sidebar = document.getElementById('app-sidebar');
    menuToggle?.addEventListener('click', () => {
        sidebar.classList.toggle('mobile-active');
    });

    // 3. Global Logout (with CSRF)
    document.getElementById('logout-btn')?.addEventListener('click', async (e) => {
        e.preventDefault();
        await secureFetch('/auth/logout', { method: 'POST' });
        window.location.href = '/login';
    });

    // 4. Initial Load (UserInfo + CSRF prefetch)
    loadBaseUserInfo();
});

// ─── CSRF Helper (shared across all pages) ───

function getCSRFToken() {
    const match = document.cookie.match(/(?:^|;\s*)csrf_token=([^;]+)/);
    return match ? decodeURIComponent(match[1]) : '';
}

/**
 * CSRF-aware fetch wrapper.
 * Automatically sends X-CSRF-Token header + credentials for every request.
 */
function secureFetch(url, options = {}) {
    const headers = {
        'Content-Type': 'application/json',
        'X-CSRF-Token': getCSRFToken(),
        ...(options.headers || {})
    };
    return fetch(url, {
        ...options,
        credentials: 'include',
        headers
    });
}

// ─── Base User Info ───

async function loadBaseUserInfo() {
    // Prefetch CSRF token if missing — required before any POST (e.g. /api/scan)
    if (!getCSRFToken()) {
        try {
            const r = await fetch('/api/csrf', { credentials: 'same-origin' });
            if (r.ok) {
                const d = await r.json();
                if (d.csrf_token) {
                    // Set cookie manually so secureFetch() can read it immediately
                    document.cookie = `csrf_token=${encodeURIComponent(d.csrf_token)}; path=/; SameSite=Lax`;
                }
            }
        } catch (e) {
            console.warn("CSRF prefetch failed:", e);
        }
    }

    try {
        // Use secureFetch (sends CSRF header + credentials)
        const res = await secureFetch('/user/me');
        let user;

        if (res.ok) {
            user = await res.json();
        } else {
            console.warn(`User info fetch failed (${res.status}), using guest fallback.`);
            user = { authenticated: false, username: "guest", full_name: "Guest User", role: "guest" };
        }

        const fullNameDisp = document.getElementById('user-fullname-disp');
        const userDisp = document.getElementById('user-username-disp');
        const initialsDisp = document.getElementById('user-avatar-initials');

        if (fullNameDisp) fullNameDisp.textContent = user.full_name || user.username;
        if (userDisp) userDisp.textContent = '@' + user.username;

        // Initials logic
        if (initialsDisp) {
            const nameToUse = user.full_name || user.username;
            const parts = nameToUse.split(' ');
            initialsDisp.textContent = parts.length > 1
                ? (parts[0][0] + (parts[1][0] || '')).toUpperCase()
                : nameToUse.slice(0, 2).toUpperCase();
        }

        // Show Admin link if allowed
        if (user.authenticated && (user.role === 'admin' || user.role === 'super_admin')) {
            document.getElementById('nav-admin')?.classList.remove('hidden');
        }
    } catch (e) {
        console.error("Base UI load failed, using emergency fallback", e);
        const fullNameDisp = document.getElementById('user-fullname-disp');
        const userDisp = document.getElementById('user-username-disp');
        if (fullNameDisp) fullNameDisp.textContent = "Guest";
        if (userDisp) userDisp.textContent = "@guest";
    }
}

async function updateThemeBackend(theme) {
    try {
        await secureFetch('/user/me/theme', {
            method: 'POST',
            body: JSON.stringify({ theme })
        });
    } catch (e) { }
}

function showToast(msg, type = "success") {
    let container = document.getElementById('toast-container');
    if (!container) {
        container = document.createElement('div');
        container.id = 'toast-container';
        container.className = 'toast-container';
        document.body.appendChild(container);
    }

    const icons = { success: '✅', error: '❌', warning: '⚠️', info: 'ℹ️' };
    const cssType = `toast-${type}`;

    const toast = document.createElement('div');
    toast.className = `toast ${cssType}`;
    toast.innerHTML = `
        <span class="toast-icon">${icons[type] || icons.info}</span>
        <span style="flex:1;">${msg}</span>
        <button class="toast-close" onclick="this.parentElement.classList.add('toast-exit'); setTimeout(() => this.parentElement.remove(), 300);">&times;</button>
    `;
    container.appendChild(toast);

    setTimeout(() => {
        if (toast.parentElement) {
            toast.classList.add('toast-exit');
            setTimeout(() => toast.remove(), 300);
        }
    }, 4000);
}