/**
 * profile.js — Profile page logic.
 * Uses secureFetch() from layout.js for CSRF-safe requests.
 */
document.addEventListener('DOMContentLoaded', () => {
    // 1. Initial Load of Full Profile info
    loadFullProfile();

    // 2. Profile Update Form
    const profileForm = document.getElementById('profile-form');
    profileForm?.addEventListener('submit', handleProfileUpdate);
});

async function loadFullProfile() {
    try {
        const res = await fetch('/user/me', { credentials: 'same-origin' });
        if (res.ok) {
            const user = await res.json();
            document.getElementById('prof-fullname').value = user.full_name || "";
            document.getElementById('prof-username').value = user.username;

            const roleBadge = document.getElementById('prof-role-badge');
            if (roleBadge) {
                roleBadge.textContent = user.role;
                roleBadge.className = `badge ${user.role}`;
            }

            const createdAt = document.getElementById('prof-created-at');
            if (createdAt && user.created_at) {
                createdAt.textContent = new Date(user.created_at).toLocaleDateString('ar-EG');
            }
        }
    } catch (e) {
        console.error("Profile load failed", e);
    }
}

async function handleProfileUpdate(e) {
    e.preventDefault();

    const fullName = document.getElementById('prof-fullname').value;
    const currentPass = document.getElementById('prof-current-pass').value;
    const newPass = document.getElementById('prof-new-pass').value;

    // 1. Update Name (uses secureFetch from layout.js for CSRF)
    try {
        const res = await secureFetch('/user/me/profile', {
            method: 'POST',
            body: JSON.stringify({ full_name: fullName })
        });
        if (res.ok) {
            // Update base UI (global name display)
            const globalDisp = document.getElementById('user-fullname-disp');
            if (globalDisp) globalDisp.textContent = fullName;
            showToast("تم تحديث البيانات بنجاح", "success");
        } else {
            const err = await res.json();
            throw new Error(err.detail || "فشل تحديث الاسم");
        }
    } catch (e) {
        showToast("فشل تحديث الاسم: " + e.message, "error");
    }

    // 2. Change Password
    if (currentPass && newPass) {
        try {
            const res = await secureFetch('/user/change-password', {
                method: 'POST',
                body: JSON.stringify({ current_password: currentPass, new_password: newPass })
            });

            if (!res.ok) {
                const err = await res.json();
                throw new Error(err.detail);
            }
            showToast("تم تغيير كلمة المرور بنجاح", "success");
            document.getElementById('prof-current-pass').value = '';
            document.getElementById('prof-new-pass').value = '';
        } catch (e) {
            showToast("خطأ في تغيير كلمة المرور: " + e.message, "error");
        }
    }
}
