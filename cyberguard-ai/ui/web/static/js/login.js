document.addEventListener('DOMContentLoaded', () => {
    const loginForm = document.getElementById('login-form');
    const errorBox = document.getElementById('error-box');
    const sec2fa = document.getElementById('2fa-section');
    const pollStatus = document.getElementById('poll-status');
    const usernameInput = document.getElementById('username');
    const passwordInput = document.getElementById('password');

    if (loginForm) {
        loginForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            hideError();

            const username = usernameInput.value;
            const password = passwordInput.value;

            try {
                // IMPORTANT: Fetch calls are async/await. We assume server works or fails cleanly.
                const res = await fetch('/auth/login', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    credentials: 'include',
                    body: JSON.stringify({ username, password })
                });

                // Robust Handling: Check Content-Type or try parse
                let data = {};
                const text = await res.text();
                try {
                    if (text && text.trim().startsWith('{')) {
                        data = JSON.parse(text);
                    }
                } catch (e) {
                    console.error("Failed to parse JSON:", text.substring(0, 100));
                }

                if (res.status === 202 || res.status === 200) {
                    if (data.challenge_id) {
                        // 2FA Challenge Started
                        loginForm.classList.add('hidden');
                        if (sec2fa) {
                            sec2fa.classList.remove('hidden');
                            startPolling(data.challenge_id);
                        }
                    } else if (data.status === "SUCCESS" || data.authenticated) {
                        // Direct login (rare if 2FA enforced)
                        window.location.href = "/";
                    }
                } else {
                    // Error (401, 403, 500)
                    // Generic Arabic Message
                    showError(data.detail || "اسم المستخدم أو كلمة المرور غير صحيحة");
                }
            } catch (err) {
                console.error(err);
                showError("حدث خطأ في الاتصال. حاول مرة أخرى.");
            }
        });
    }

    function showError(msg) {
        if (errorBox) {
            errorBox.textContent = msg;
            errorBox.classList.remove('hidden');
        }
    }

    function hideError() {
        if (errorBox) {
            errorBox.classList.add('hidden');
        }
    }

    function startPolling(challengeId) {
        let attempts = 0;
        const maxAttempts = 1800; // 1 hour (matching server TTL)

        const interval = setInterval(async () => {
            attempts++;
            if (attempts > maxAttempts) {
                clearInterval(interval);
                showError("انتهى وقت الانتظار. حاول مرة أخرى.");
                setTimeout(() => window.location.reload(), 3000);
                return;
            }

            try {
                const res = await fetch(`/auth/challenge/${challengeId}`, { credentials: 'include' });
                if (res.status !== 200) {
                    // Stop on error/denial (403)
                    clearInterval(interval);
                    let errMsg = "فشل التحقق";
                    try {
                        const errData = await res.json();
                        errMsg = errData.detail || errMsg;
                    } catch (e) { }

                    showError(errMsg);
                    setTimeout(() => window.location.reload(), 3000);
                    return;
                }

                const data = await res.json();
                if (data.status === "SUCCESS" || data.status === "APPROVED") {
                    clearInterval(interval);
                    if (pollStatus) pollStatus.textContent = "✅ تم الدخول بنجاح!";
                    setTimeout(() => window.location.href = "/", 1000);
                } else if (data.status === "DENIED" || data.status === "EXPIRED") {
                    clearInterval(interval);
                    showError("تم رفض الطلب أو انتهاء الوقت.");
                    setTimeout(() => window.location.reload(), 3000);
                }
            } catch (e) {
                console.error("Poll error", e);
            }
        }, 2000);
    }
});
