document.addEventListener('DOMContentLoaded', () => {
    // NOTE: Theme toggle, secureFetch, getCSRFToken, showToast are all
    // provided by layout.js which loads first via base.html.

    // 1. Tabs
    const tabs = document.querySelectorAll('.tab-btn');
    const contents = document.querySelectorAll('.tab-content');

    tabs.forEach(btn => {
        btn.addEventListener('click', () => {
            tabs.forEach(t => t.classList.remove('active'));
            contents.forEach(c => c.classList.add('hidden'));

            btn.classList.add('active');
            const target = btn.dataset.tab;
            const content = document.getElementById(`tab-${target}`);
            if (content) content.classList.remove('hidden');

            if (target === 'users') loadUsers();
            if (target === 'approvers') loadApprovers();
            if (target === 'audit') loadAuditLogs();
        });
    });

    // 3. Initial Load
    loadUsers();

    // 4. Modal Handling
    const modal = document.getElementById('user-modal');
    const openCreateBtn = document.getElementById('create-user-btn');
    const closeModalBtn = document.getElementById('close-modal-btn');
    const userForm = document.getElementById('user-form');

    if (openCreateBtn) {
        openCreateBtn.addEventListener('click', () => openUserModal());
    }
    if (closeModalBtn) {
        closeModalBtn.addEventListener('click', () => modal.close());
    }
    if (userForm) {
        userForm.addEventListener('submit', handleUserSubmit);
    }

    // 5. Role Change → Auto-fill Permissions
    const roleSelect = document.getElementById('user-role');
    if (roleSelect) {
        roleSelect.addEventListener('change', () => {
            const editId = document.getElementById('edit-user-id').value;
            if (!editId) {
                applyRoleDefaults(roleSelect.value);
            } else {
                if (confirm("هل تريد تعيين الصلاحيات الافتراضية لهذه الرتبة؟\nسيتم استبدال الصلاحيات الحالية.")) {
                    applyRoleDefaults(roleSelect.value);
                }
            }
        });
    }

    // 6. Global Listeners
    document.getElementById('refresh-audit-btn')?.addEventListener('click', loadAuditLogs);
    document.getElementById('refresh-approvers-btn')?.addEventListener('click', loadApprovers);
    document.getElementById('logout-btn')?.addEventListener('click', logout);
});

// NOTE: secureFetch(), getCSRFToken(), showToast(), updateThemeBackend()
// are all defined in layout.js (loaded globally via base.html)


// ─── Constants ───

const ALL_PERMISSIONS = [
    'ADMIN_USERS', 'VIEW_LOGS', 'SCAN_RUN', 'SCAN_VIEW_REPORT', 'MANAGE_SETTINGS'
];

const PERM_LABELS = {
    'ADMIN_USERS': 'إدارة المستخدمين',
    'VIEW_LOGS': 'عرض السجلات',
    'SCAN_RUN': 'تشغيل الفحص',
    'SCAN_VIEW_REPORT': 'عرض التقارير',
    'MANAGE_SETTINGS': 'إدارة الإعدادات'
};

// ─── Role-Based Default Permissions ───

const ROLE_DEFAULTS = {
    super_admin: ['ADMIN_USERS', 'VIEW_LOGS', 'SCAN_RUN', 'SCAN_VIEW_REPORT', 'MANAGE_SETTINGS'],
    admin: ['ADMIN_USERS', 'VIEW_LOGS', 'SCAN_RUN', 'SCAN_VIEW_REPORT'],
    member: ['SCAN_VIEW_REPORT']
};

function applyRoleDefaults(role) {
    const defaults = ROLE_DEFAULTS[role] || [];
    renderPermissionCheckboxes(defaults);
}

// ─── Loaders ───

async function loadUsers() {
    const tbody = document.querySelector('#users-table tbody');
    if (!tbody) return;

    tbody.innerHTML = '<tr><td colspan="6" class="text-center">Loading...</td></tr>';

    try {
        const res = await fetch('/admin/users', { credentials: 'same-origin' });
        if (!res.ok) throw new Error("Failed to load users");
        const users = await res.json();

        tbody.innerHTML = '';
        if (users.length === 0) {
            tbody.innerHTML = '<tr><td colspan="6" class="text-center text-muted">لا يوجد مستخدمون</td></tr>';
            return;
        }

        users.forEach(u => {
            const tr = document.createElement('tr');

            const perms = Array.isArray(u.permissions) ? u.permissions : [];
            const permsBadges = perms.length > 0
                ? perms.map(p => `<span class="badge member">${escapeHtml(p)}</span>`).join(' ')
                : '<span class="badge no-perms">No perms</span>';

            tr.innerHTML = `
                <td>${u.id}</td>
                <td><strong>${escapeHtml(u.username)}</strong></td>
                <td>${escapeHtml(u.full_name || '-')}</td>
                <td><span class="badge ${u.role}">${u.role}</span></td>
                <td>${permsBadges}</td>
                <td class="flex gap-2">
                    <button class="btn-sm secondary edit-btn" data-user-id="${u.id}">تعديل</button>
                    <button class="btn-sm danger delete-btn" data-id="${u.id}">حذف</button>
                </td>
            `;
            tr.querySelector('.edit-btn')._userData = u;
            tbody.appendChild(tr);
        });

        // Update Stats
        updateStats(users);

        // Attach Listeners
        tbody.querySelectorAll('.edit-btn').forEach(btn => {
            btn.addEventListener('click', () => openUserModal(btn._userData));
        });
        tbody.querySelectorAll('.delete-btn').forEach(btn => {
            btn.addEventListener('click', () => deleteUser(btn.dataset.id));
        });

    } catch (e) {
        tbody.innerHTML = `<tr><td colspan="6" class="text-danger">Error: ${escapeHtml(e.message)}</td></tr>`;
    }
}

function updateStats(users) {
    const totalUsers = users.length;
    const admins = users.filter(u => u.role === 'admin' || u.role === 'super_admin').length;
    
    const totalDisp = document.getElementById('stats-total-users');
    const adminDisp = document.getElementById('stats-total-admins');
    
    if (totalDisp) totalDisp.textContent = totalUsers;
    if (adminDisp) adminDisp.textContent = admins;

    // Audit logs count for today
    loadAuditStats();
}

async function loadAuditStats() {
    try {
        const res = await fetch('/admin/audit', { credentials: 'same-origin' });
        if (!res.ok) return;
        const logs = await res.json();
        
        const today = new Date().toDateString();
        const todayLogs = logs.filter(l => new Date(l.timestamp).toDateString() === today).length;
        
        const auditDisp = document.getElementById('stats-today-audit');
        if (auditDisp) auditDisp.textContent = todayLogs;
    } catch (e) {
        console.error("Failed to load audit stats", e);
    }
}

async function loadAuditLogs() {
    const tbody = document.querySelector('#audit-table tbody');
    if (!tbody) return;
    tbody.innerHTML = '<tr><td colspan="6" class="text-center">Loading...</td></tr>';

    try {
        const res = await fetch('/admin/audit', { credentials: 'same-origin' });
        if (!res.ok) throw new Error("Failed");
        const logs = await res.json();

        tbody.innerHTML = '';
        logs.forEach(l => {
            const tr = document.createElement('tr');

            let detailsHtml = '';
            try {
                const det = JSON.parse(l.details);
                if (det.diff) {
                    detailsHtml = '<div class="text-xs">';
                    for (const [field, change] of Object.entries(det.diff)) {
                        detailsHtml += `<div><strong>${escapeHtml(field)}:</strong> `;
                        if (change.old !== undefined) detailsHtml += `<span class="text-danger">${truncate(JSON.stringify(change.old), 50)}</span> → `;
                        detailsHtml += `<span class="text-success">${truncate(JSON.stringify(change.new), 50)}</span></div>`;
                    }
                    detailsHtml += '</div>';
                } else {
                    detailsHtml = `<small>${truncate(JSON.stringify(det), 60)}</small>`;
                }
            } catch (e) {
                detailsHtml = `<small>${escapeHtml(l.details)}</small>`;
            }

            tr.innerHTML = `
                <td><small>${new Date(l.timestamp).toLocaleString()}</small></td>
                <td>${l.user_id || 'System'}</td>
                <td><strong>${escapeHtml(l.action)}</strong></td>
                <td>${escapeHtml(l.role || '-')}</td>
                <td><small>${escapeHtml(l.ip)}</small></td>
                <td>${detailsHtml}</td>
            `;
            tbody.appendChild(tr);
        });
    } catch (e) {
        tbody.innerHTML = `<tr><td colspan="6" class="text-danger">Error: ${escapeHtml(e.message)}</td></tr>`;
    }
}

async function loadApprovers() {
    const container = document.getElementById('approvers-list');
    if (!container) return;

    container.innerHTML = '<p class="text-center text-muted">جاري التحميل...</p>';

    try {
        const res = await fetch('/admin/approvers', { credentials: 'same-origin' });
        if (!res.ok) throw new Error("Failed to load approvers");
        const approvers = await res.json();

        if (approvers.length === 0) {
            container.innerHTML = '<p class="text-center text-muted">لا يوجد مصادقون معتمدون</p>';
            return;
        }

        container.innerHTML = approvers.map(a => `
            <div class="glass-card p-4">
                <strong>Telegram ID:</strong> ${a.telegram_user_id}<br>
                <small class="text-muted">أضيف بواسطة: ${escapeHtml(a.added_by || '-')}</small><br>
                <small class="text-muted">${new Date(a.created_at).toLocaleString()}</small>
            </div>
        `).join('');
    } catch (e) {
        container.innerHTML = `<p class="text-danger">خطأ: ${escapeHtml(e.message)}</p>`;
    }
}

// ─── Modal & Forms ───

function openUserModal(user = null) {
    const modal = document.getElementById('user-modal');
    const title = document.getElementById('modal-title');
    const idInput = document.getElementById('edit-user-id');
    const userInput = document.getElementById('user-username');
    const fullInput = document.getElementById('user-fullname');
    const roleInput = document.getElementById('user-role');
    const activeInput = document.getElementById('user-active');

    document.getElementById('user-form').reset();

    if (user) {
        title.textContent = "تعديل المستخدم: " + user.username;
        idInput.value = user.id;
        userInput.value = user.username;
        userInput.disabled = true;
        fullInput.value = user.full_name || "";
        roleInput.value = user.role;
        activeInput.value = user.is_active ? "true" : "false";

        const perms = Array.isArray(user.permissions) ? user.permissions : [];
        renderPermissionCheckboxes(perms);

    } else {
        title.textContent = "إنشاء مستخدم جديد";
        idInput.value = "";
        userInput.value = "";
        userInput.disabled = false;
        activeInput.value = "true";

        applyRoleDefaults(roleInput.value);
    }

    modal.showModal();
}

function renderPermissionCheckboxes(selectedPerms = []) {
    const container = document.getElementById('user-perms-container');
    if (!container) return;

    container.innerHTML = ALL_PERMISSIONS.map(perm => {
        const checked = selectedPerms.includes(perm) ? 'checked' : '';
        const label = PERM_LABELS[perm] || perm;
        return `
            <label class="checkbox-label">
                <input type="checkbox" name="permissions" value="${perm}" ${checked}>
                ${escapeHtml(label)}
            </label>
        `;
    }).join('');
}

async function handleUserSubmit(e) {
    e.preventDefault();

    const id = document.getElementById('edit-user-id').value;
    const isEdit = !!id;

    const payload = {
        username: document.getElementById('user-username').value,
        full_name: document.getElementById('user-fullname').value,
        role: document.getElementById('user-role').value,
        is_active: document.getElementById('user-active').value === "true"
    };

    const pass = document.getElementById('user-password').value;
    if (pass) payload.password = pass;

    const perms = Array.from(document.querySelectorAll('input[name="permissions"]:checked'))
        .map(cb => cb.value);
    payload.permissions = perms;


    const url = isEdit ? `/admin/users/${id}` : '/admin/users';
    const method = isEdit ? 'PATCH' : 'POST';

    try {
        const res = await secureFetch(url, {
            method: method,
            body: JSON.stringify(payload)
        });

        if (!res.ok) {
            const err = await res.json();
            throw new Error(err.detail || "فشلت العملية");
        }

        document.getElementById('user-modal').close();
        showToast("تم حفظ بيانات المستخدم بنجاح", "success");
        loadUsers();

    } catch (err) {
        showToast(err.message, "error");
    }
}

async function deleteUser(id) {
    if (!confirm("هل أنت متأكد من حذف هذا المستخدم؟\nلا يمكن التراجع عن هذا الإجراء.")) return;

    try {
        const res = await secureFetch(`/admin/users/${id}`, { method: 'DELETE' });
        if (!res.ok) {
            const err = await res.json();
            throw new Error(err.detail || "فشل الحذف");
        }
        showToast("تم حذف المستخدم بنجاح", "success");
        loadUsers();
    } catch (err) {
        showToast(err.message, "error");
    }
}

async function logout(e) {
    if (e) e.preventDefault();
    await secureFetch('/auth/logout', { method: 'POST' });
    window.location.href = '/login';
}

// ─── Utils (CSP-Clean: ZERO inline styles) ───

function escapeHtml(str) {
    if (!str) return '';
    return String(str).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

function truncate(str, n) {
    if (!str) return '';
    return str.length > n ? str.substr(0, n - 1) + '&hellip;' : str;
}

function showToast(msg, type = "success") {
    let container = document.getElementById('toast-container');
    if (!container) {
        container = document.createElement('div');
        container.id = 'toast-container';
        container.className = 'toast-container';
        document.body.appendChild(container);
    }

    const toast = document.createElement('div');
    toast.className = `toast ${type}`;
    toast.textContent = msg;
    container.appendChild(toast);
    setTimeout(() => {
        toast.classList.add('toast-fade');
        setTimeout(() => toast.remove(), 300);
    }, 3500);
}
