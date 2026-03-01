/**
 * app.js — AXE Security Dashboard Logic
 */

// ============================================================
// PARTICLES / HEX STREAM
// ============================================================
function initHexStream() {
    const el = document.getElementById('hexStream');
    if (!el) return;
    const chars = '0123456789ABCDEF';
    let content = '';
    for (let row = 0; row < 80; row++) {
        let line = '';
        for (let col = 0; col < 34; col++) line += chars[Math.floor(Math.random() * 16)] + (col % 2 === 1 ? ' ' : '');
        content += line + '\n';
    }
    // Duplicate for seamless scroll
    el.textContent = content + content;
}

// ============================================================
// COUNTER ANIMATION
// ============================================================
function animateCounters() {
    document.querySelectorAll('.stat-num').forEach(el => {
        const target = parseInt(el.dataset.target);
        const duration = 1200;
        const start = performance.now();
        function update(now) {
            const progress = Math.min((now - start) / duration, 1);
            const eased = 1 - Math.pow(1 - progress, 3);
            el.textContent = Math.round(eased * target);
            if (progress < 1) requestAnimationFrame(update);
        }
        requestAnimationFrame(update);
    });
}

// ============================================================
// TOAST
// ============================================================
function showToast(msg) {
    let toast = document.querySelector('.toast');
    if (!toast) {
        toast = document.createElement('div');
        toast.className = 'toast';
        document.body.appendChild(toast);
    }
    toast.textContent = msg;
    toast.classList.add('show');
    setTimeout(() => toast.classList.remove('show'), 2200);
}

// ============================================================
// CIPHER SECTION
// ============================================================
let currentCipher = null;
let lastToken = '';

document.getElementById('generateKeyBtn').addEventListener('click', () => {
    const key = SimCipher.generateKey();
    document.getElementById('cipherKey').value = key;
    currentCipher = new SimCipher(key);
    showToast('🔑 New 256-bit key generated!');
});

document.getElementById('encryptBtn').addEventListener('click', () => {
    const key = document.getElementById('cipherKey').value.trim();
    const plaintext = document.getElementById('plaintext').value;

    if (!key) { alert('Please generate a key first!'); return; }
    if (!plaintext) { alert('Please enter a message to encrypt.'); return; }

    try {
        currentCipher = new SimCipher(key);
        const token = currentCipher.encrypt(plaintext);
        lastToken = token;

        const resultEl = document.getElementById('cipherResult');
        resultEl.innerHTML = '';
        resultEl.style.color = 'var(--accent2)';
        resultEl.textContent = token;

        document.getElementById('integrityBadge').style.display = 'flex';
        document.getElementById('tamperedToken').value = token;
    } catch (e) {
        alert('Encryption error: ' + e.message);
    }
});

document.getElementById('decryptBtn').addEventListener('click', () => {
    const key = document.getElementById('cipherKey').value.trim();
    const tokenEl = document.getElementById('cipherResult');
    const token = tokenEl.textContent.trim();

    if (!key || !token || token.includes('Generate')) {
        alert('Encrypt something first!'); return;
    }

    try {
        const cipher = new SimCipher(key);
        const decrypted = cipher.decrypt(token);
        document.getElementById('plaintext').value = decrypted;
        showToast('✅ Decrypted successfully!');
    } catch (e) {
        showToast('❌ ' + e.message);
    }
});

document.getElementById('copyTokenBtn').addEventListener('click', () => {
    const text = document.getElementById('cipherResult').textContent.trim();
    if (!text || text.includes('Generate')) return;
    navigator.clipboard.writeText(text).then(() => showToast('⎘ Token copied!'));
});

// ============================================================
// TAMPER TEST
// ============================================================
document.getElementById('tamperBtn').addEventListener('click', () => {
    const key = document.getElementById('cipherKey').value.trim();
    const token = document.getElementById('tamperedToken').value.trim();

    if (!key) { alert('Generate a key and encrypt first!'); return; }
    if (!token) { alert('Enter a token to tamper with.'); return; }

    const resultEl = document.getElementById('tamperResult');
    resultEl.style.display = 'block';

    try {
        const cipher = new SimCipher(key);
        const decrypted = cipher.decrypt(token);
        resultEl.className = 'tamper-result success';
        resultEl.textContent = '⚠️ Decrypted (token was NOT tampered): "' + decrypted + '"';
    } catch (e) {
        resultEl.className = 'tamper-result fail';
        resultEl.textContent = '🛡️ BLOCKED — ' + e.message;
    }
});

// ============================================================
// PASSWORD HASHING
// ============================================================
const passInput = document.getElementById('passwordInput');
const strengthBar = document.getElementById('strengthBar');
const strengthLabel = document.getElementById('strengthLabel');

passInput.addEventListener('input', () => {
    const val = passInput.value;
    let score = 0;
    if (val.length >= 8) score++;
    if (val.length >= 12) score++;
    if (/[A-Z]/.test(val)) score++;
    if (/[0-9]/.test(val)) score++;
    if (/[^A-Za-z0-9]/.test(val)) score++;

    const levels = [
        { w: '0%', color: 'transparent', label: '' },
        { w: '20%', color: '#ff4d6d', label: '🔴 Very Weak' },
        { w: '40%', color: '#ff9a3c', label: '🟠 Weak' },
        { w: '60%', color: '#ffd60a', label: '🟡 Fair' },
        { w: '80%', color: '#06d6a0', label: '🟢 Strong' },
        { w: '100%', color: '#00d4ff', label: '💎 Very Strong' },
    ];
    const l = levels[score] || levels[0];
    strengthBar.style.width = l.w;
    strengthBar.style.background = l.color;
    strengthLabel.textContent = l.label;
});
passInput.dispatchEvent(new Event('input')); // init

document.getElementById('togglePassBtn').addEventListener('click', () => {
    passInput.type = passInput.type === 'password' ? 'text' : 'password';
});

let lastHash = '';

document.getElementById('hashBtn').addEventListener('click', () => {
    const password = passInput.value;
    if (!password) { alert('Enter a password!'); return; }

    const btn = document.getElementById('hashBtn');
    btn.textContent = '⏳ Hashing...';
    btn.disabled = true;

    // Simulate PBKDF2 delay
    setTimeout(() => {
        const hash = SimHasher.hashPassword(password);
        lastHash = hash;

        const resultEl = document.getElementById('hashResult');
        resultEl.style.color = 'var(--purple)';

        // Color-code the hash parts
        const parts = hash.split('$').filter(p => p);
        resultEl.innerHTML = `<span style="color:var(--text3)">$</span><span style="color:var(--accent)">axe</span><span style="color:var(--text3)">$</span><span style="color:var(--accent)">v1</span><span style="color:var(--text3)">$</span><span style="color:var(--green)">100000</span><span style="color:var(--text3)">$</span><span style="color:var(--accent2)">${parts[3]}</span><span style="color:var(--text3)">$</span><span style="color:var(--purple)">${parts[4]}</span>`;

        document.getElementById('hashParts').style.display = 'flex';
        document.getElementById('verifyHash').value = hash;

        btn.textContent = '🔨 Hash Password';
        btn.disabled = false;
        showToast('🔨 Password hashed successfully!');
    }, 400);
});

// ============================================================
// VERIFY
// ============================================================
document.getElementById('verifyBtn').addEventListener('click', () => {
    const password = document.getElementById('verifyInput').value;
    const hash = document.getElementById('verifyHash').value.trim();

    if (!password) { alert('Enter a password to verify!'); return; }
    if (!hash) { alert('Enter a stored hash!'); return; }

    const resultEl = document.getElementById('verifyResult');
    resultEl.style.display = 'block';

    const ok = SimHasher.verifyPassword(password, hash);
    if (ok) {
        resultEl.className = 'verify-result success';
        resultEl.textContent = '✅ Password is VALID — Verification successful!';
    } else {
        resultEl.className = 'verify-result fail';
        resultEl.textContent = '❌ Password is INVALID — Does not match the stored hash.';
    }
});

// ============================================================
// INTERSECTION OBSERVER (counter trigger on scroll)
// ============================================================
const statsEl = document.getElementById('stats');
let counterTriggered = false;
const observer = new IntersectionObserver((entries) => {
    if (entries[0].isIntersecting && !counterTriggered) {
        counterTriggered = true;
        animateCounters();
    }
}, { threshold: 0.3 });
if (statsEl) observer.observe(statsEl);

// ============================================================
// INIT
// ============================================================
window.addEventListener('DOMContentLoaded', () => {
    initHexStream();

    // Trigger password strength init
    passInput.dispatchEvent(new Event('input'));

    // Active nav link
    const sections = document.querySelectorAll('section[id]');
    const links = document.querySelectorAll('.nav-link');
    window.addEventListener('scroll', () => {
        let current = '';
        sections.forEach(s => {
            if (window.scrollY >= s.offsetTop - 120) current = s.id;
        });
        links.forEach(l => {
            l.style.color = l.getAttribute('href') === '#' + current ? 'var(--text)' : '';
            l.style.background = l.getAttribute('href') === '#' + current ? 'var(--surface2)' : '';
        });
    });
});
