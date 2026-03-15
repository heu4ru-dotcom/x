document.addEventListener('DOMContentLoaded', () => {
    const requestForm = document.getElementById('reset-request-form');
    const pollingSection = document.getElementById('polling-section');
    const newPasswordForm = document.getElementById('new-password-form');
    const msgBox = document.getElementById('message-box');

    // IDs from updated template
    const usernameInput = document.getElementById('reset-username');
    const newPassInput = document.getElementById('new-password');

    // Step 1: Request
    if (requestForm) {
        requestForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const username = usernameInput.value;
            showMessage("جاري المعالجة... (يرجى انتظار الموافقة)", "info");

            try {
                // Must include credentials because backend might set a cookie here?
                // Actually backend usually sets cookie on response. 
                // But including it is safer.
                const res = await fetch('/auth/request-password-reset', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    credentials: 'include',
                    body: JSON.stringify({ username })
                });

                // Always 200/202
                if (res.ok) {
                    requestForm.classList.add('hidden');
                    pollingSection.classList.remove('hidden');
                    startPolling();
                } else {
                    showMessage("حدث خطأ. حاول مرة أخرى.", "danger");
                }
            } catch (err) {
                console.error(err);
                showMessage("خطأ في الاتصال.", "danger");
            }
        });
    }

    // Step 2: Poll
    function startPolling() {
        let attempts = 0;
        const maxAttempts = 150; // 5 mins

        const interval = setInterval(async () => {
            attempts++;
            if (attempts > maxAttempts) {
                clearInterval(interval);
                showMessage("انتهت صلاحية الجلسة.", "danger");
                setTimeout(() => window.location.reload(), 4000);
                return;
            }

            try {
                // CRITICAL: include cookies
                const res = await fetch('/auth/reset-status', { credentials: 'include' });

                if (res.status === 403 || res.status === 404) {
                    clearInterval(interval);
                    // Treat 403 as final failure
                    showMessage("انتهت صلاحية الطلب أو غير مصرح.", "danger");
                    setTimeout(() => window.location.reload(), 4000);
                    return;
                }

                const data = await res.json();
                if (data.status === "APPROVED") {
                    clearInterval(interval);
                    pollingSection.classList.add('hidden');
                    newPasswordForm.classList.remove('hidden');
                    showMessage("وافق المدير! ضع كلمة المرور الجديدة.", "success");

                } else if (data.status === "DENIED" || data.status === "EXPIRED") {
                    clearInterval(interval);
                    pollingSection.classList.add('hidden');
                    showMessage("تم رفض الطلب أو انتهاء الصلاحية.", "danger");
                    setTimeout(() => window.location.reload(), 4000);
                }
            } catch (e) {
                console.error(e);
            }
        }, 2000);
    }

    // Step 3: Set Password
    if (newPasswordForm) {
        newPasswordForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const newPass = newPassInput.value;

            try {
                // CRITICAL: include cookies to send the reset token cookie back
                const res = await fetch('/auth/complete-password-reset', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    credentials: 'include',
                    body: JSON.stringify({ new_password: newPass })
                });

                const data = await res.json();
                if (res.ok && data.status === "SUCCESS") {
                    newPasswordForm.classList.add('hidden');
                    showMessage("تم تغيير كلمة المرور بنجاح! جاري التوجيه...", "success");
                    setTimeout(() => window.location.href = "/login", 2000);
                } else {
                    showMessage(data.detail || "خطأ في التعيين.", "danger");
                }
            } catch (err) {
                showMessage("خطأ في الاتصال", "danger");
            }
        });
    }

    function showMessage(text, type) {
        if (msgBox) {
            msgBox.textContent = text;
            msgBox.className = `alert alert-${type} mt-4`;
            msgBox.classList.remove('hidden');
        }
    }
});
