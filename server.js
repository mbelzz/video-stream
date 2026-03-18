const crypto = require('crypto');
const express = require('express');
const multer = require('multer');
const fs = require('fs-extra');
const path = require('path');
const cors = require('cors');

const app = express();
const sessions = new Map();
const SESSION_COOKIE = 'streaming_session';
const SESSION_TTL_MS = 1000 * 60 * 60 * 12;
const USERS_FILE = path.join(__dirname, 'data', 'users.json');
const LOGIN_PAGE = path.join(__dirname, 'views', 'login.html');
const DASHBOARD_PAGE = path.join(__dirname, 'views', 'dashboard.html');
const USERNAME_REGEX = /^[a-z0-9._-]{3,32}$/;
const ALLOWED_ROLES = new Set(['admin', 'viewer']);

const upload = multer({
    dest: 'uploads/temp/',
    fileFilter: (req, file, cb) => {
        const videoExts = /\.(mp4|webm|mov|mkv|avi|flv|wmv)$/i;
        if (videoExts.test(file.originalname) || file.mimetype.startsWith('video/') || file.originalname === 'blob') {
            cb(null, true);
        } else {
            cb(new Error('Cuma boleh video bray!'), false);
        }
    }
});

app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: false }));

function parseCookies(header = '') {
    return header
        .split(';')
        .map((part) => part.trim())
        .filter(Boolean)
        .reduce((acc, entry) => {
            const separator = entry.indexOf('=');
            if (separator === -1) return acc;
            const key = entry.slice(0, separator);
            const value = entry.slice(separator + 1);
            acc[key] = decodeURIComponent(value);
            return acc;
        }, {});
}

async function loadUsers() {
    try {
        const users = await fs.readJson(USERS_FILE);
        return Array.isArray(users) ? users : [];
    } catch (error) {
        console.error('🔥 Gagal baca users.json:', error.message);
        return [];
    }
}

async function saveUsers(users) {
    await fs.writeJson(USERS_FILE, users, { spaces: 2 });
}

function hashPassword(password, salt) {
    return new Promise((resolve, reject) => {
        crypto.scrypt(password, salt, 64, (error, derivedKey) => {
            if (error) return reject(error);
            resolve(derivedKey.toString('hex'));
        });
    });
}

async function buildPasswordRecord(password) {
    const salt = crypto.randomBytes(16).toString('hex');
    const hash = await hashPassword(password, salt);
    return { salt, hash };
}

async function verifyPassword(user, plainPassword) {
    const hashed = await hashPassword(plainPassword, user.password.salt);
    const stored = Buffer.from(user.password.hash, 'hex');
    const incoming = Buffer.from(hashed, 'hex');

    if (stored.length !== incoming.length) return false;
    return crypto.timingSafeEqual(stored, incoming);
}

function createSession(user) {
    const token = crypto.randomBytes(32).toString('hex');
    sessions.set(token, {
        username: user.username,
        role: user.role,
        expiresAt: Date.now() + SESSION_TTL_MS
    });
    return token;
}

function clearSession(token) {
    if (token) sessions.delete(token);
}

function getSession(req) {
    const cookies = parseCookies(req.headers.cookie);
    const token = cookies[SESSION_COOKIE];
    if (!token) return null;

    const session = sessions.get(token);
    if (!session) return null;

    if (session.expiresAt < Date.now()) {
        sessions.delete(token);
        return null;
    }

    session.expiresAt = Date.now() + SESSION_TTL_MS;
    return { token, ...session };
}

function attachSessionCookie(res, token) {
    const isProduction = process.env.NODE_ENV === 'production';
    const cookieParts = [
        `${SESSION_COOKIE}=${encodeURIComponent(token)}`,
        'Path=/',
        'HttpOnly',
        'SameSite=Lax',
        `Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}`
    ];

    if (isProduction) {
        cookieParts.push('Secure');
    }

    res.setHeader('Set-Cookie', cookieParts.join('; '));
}

function clearSessionCookie(res) {
    res.setHeader('Set-Cookie', `${SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`);
}

function unauthorizedResponse(req, res) {
    if ((req.headers.accept || '').includes('text/html')) {
        return res.redirect('/login');
    }

    return res.status(401).json({ status: 'error', message: 'Login dulu bray.' });
}

function requireAuth(req, res, next) {
    const session = getSession(req);
    if (!session) return unauthorizedResponse(req, res);
    req.session = session;
    return next();
}

function requireRole(role) {
    return (req, res, next) => {
        if (!req.session || req.session.role !== role) {
            return res.status(403).json({ status: 'error', message: 'Role lu belum boleh ke sini.' });
        }

        return next();
    };
}

function sanitizeFilename(name) {
    const rawName = path.basename(String(name || 'video'));
    const sanitized = rawName.replace(/[^a-zA-Z0-9._-]/g, '_').replace(/_+/g, '_');
    return sanitized || `video-${Date.now()}.mp4`;
}

function safeCompletedFile(filename) {
    return path.join(__dirname, 'uploads', 'completed', sanitizeFilename(filename));
}

function sanitizeUsername(username) {
    return String(username || '').trim().toLowerCase();
}

function isValidUsername(username) {
    return USERNAME_REGEX.test(username);
}

function serializeUser(user) {
    return {
        username: user.username,
        role: user.role,
        createdAt: user.createdAt || null
    };
}

app.get('/', (req, res) => {
    const session = getSession(req);
    return res.redirect(session ? '/dashboard' : '/login');
});

app.get('/login', (req, res) => {
    const session = getSession(req);
    if (session) return res.redirect('/dashboard');
    return res.sendFile(LOGIN_PAGE);
});

app.post('/login', async (req, res) => {
    const { username, password } = req.body;
    if (!username || !password) {
        return res.status(400).json({ status: 'error', message: 'Username dan password wajib diisi.' });
    }

    try {
        const users = await loadUsers();
        const normalizedUsername = sanitizeUsername(username);
        const user = users.find((entry) => entry.username === normalizedUsername);

        if (!user || !(await verifyPassword(user, password))) {
            return res.status(401).json({ status: 'error', message: 'Login gagal bray.' });
        }

        const token = createSession(user);
        attachSessionCookie(res, token);

        return res.json({
            status: 'success',
            user: {
                username: user.username,
                role: user.role
            }
        });
    } catch (error) {
        console.error('🔥 Login error:', error);
        return res.status(500).json({ status: 'error', message: 'Server lagi oleng pas login.' });
    }
});

app.post('/logout', requireAuth, (req, res) => {
    clearSession(req.session.token);
    clearSessionCookie(res);
    return res.json({ status: 'success' });
});

app.post('/change-password', requireAuth, async (req, res) => {
    const { currentPassword, newPassword } = req.body;

    if (!currentPassword || !newPassword) {
        return res.status(400).json({ status: 'error', message: 'Password lama dan baru wajib diisi.' });
    }

    if (newPassword.length < 10) {
        return res.status(400).json({ status: 'error', message: 'Password baru minimal 10 karakter bray.' });
    }

    if (currentPassword === newPassword) {
        return res.status(400).json({ status: 'error', message: 'Password baru harus beda dari yang lama.' });
    }

    try {
        const users = await loadUsers();
        const userIndex = users.findIndex((entry) => entry.username === req.session.username);

        if (userIndex === -1) {
            return res.status(404).json({ status: 'error', message: 'User nggak ketemu.' });
        }

        const user = users[userIndex];
        const validCurrentPassword = await verifyPassword(user, currentPassword);
        if (!validCurrentPassword) {
            return res.status(401).json({ status: 'error', message: 'Password lama salah bray.' });
        }

        users[userIndex] = {
            ...user,
            password: await buildPasswordRecord(newPassword)
        };

        await saveUsers(users);

        return res.json({ status: 'success', message: 'Password berhasil diganti.' });
    } catch (error) {
        console.error('Password change error:', error);
        return res.status(500).json({ status: 'error', message: 'Gagal ganti password, server lagi oleng.' });
    }
});

app.get('/admin/users', requireAuth, requireRole('admin'), async (req, res) => {
    try {
        const users = await loadUsers();
        return res.json(users.map(serializeUser));
    } catch (error) {
        console.error('List users error:', error);
        return res.status(500).json({ status: 'error', message: 'Gagal ambil daftar user.' });
    }
});

app.post('/admin/users', requireAuth, requireRole('admin'), async (req, res) => {
    const username = sanitizeUsername(req.body.username);
    const password = String(req.body.password || '');
    const requestedRole = String(req.body.role || 'viewer').toLowerCase();
    const role = ALLOWED_ROLES.has(requestedRole) ? requestedRole : 'viewer';

    if (!isValidUsername(username)) {
        return res.status(400).json({ status: 'error', message: 'Username cuma boleh huruf kecil, angka, titik, underscore, strip. Panjang 3-32.' });
    }

    if (password.length < 10) {
        return res.status(400).json({ status: 'error', message: 'Password awal minimal 10 karakter bray.' });
    }

    try {
        const users = await loadUsers();
        if (users.some((entry) => entry.username === username)) {
            return res.status(409).json({ status: 'error', message: 'Username udah kepakai bro.' });
        }

        const newUser = {
            username,
            role,
            createdAt: new Date().toISOString(),
            password: await buildPasswordRecord(password)
        };

        users.push(newUser);
        await saveUsers(users);

        return res.status(201).json({
            status: 'success',
            message: `User ${username} berhasil dibuat.`,
            user: serializeUser(newUser)
        });
    } catch (error) {
        console.error('Create user error:', error);
        return res.status(500).json({ status: 'error', message: 'Gagal bikin user baru.' });
    }
});

app.delete('/admin/users/:username', requireAuth, requireRole('admin'), async (req, res) => {
    const username = sanitizeUsername(req.params.username);

    if (!isValidUsername(username)) {
        return res.status(400).json({ status: 'error', message: 'Username target nggak valid.' });
    }

    if (username === req.session.username) {
        return res.status(400).json({ status: 'error', message: 'Admin nggak boleh hapus akun sendiri.' });
    }

    try {
        const users = await loadUsers();
        const userIndex = users.findIndex((entry) => entry.username === username);

        if (userIndex === -1) {
            return res.status(404).json({ status: 'error', message: 'User nggak ketemu.' });
        }

        users.splice(userIndex, 1);
        await saveUsers(users);

        return res.json({ status: 'success', message: `User ${username} berhasil dihapus.` });
    } catch (error) {
        console.error('Delete user error:', error);
        return res.status(500).json({ status: 'error', message: 'Gagal hapus user.' });
    }
});

app.post('/admin/users/:username/reset-password', requireAuth, requireRole('admin'), async (req, res) => {
    const username = sanitizeUsername(req.params.username);
    const newPassword = String(req.body.newPassword || '');

    if (!isValidUsername(username)) {
        return res.status(400).json({ status: 'error', message: 'Username target nggak valid.' });
    }

    if (newPassword.length < 10) {
        return res.status(400).json({ status: 'error', message: 'Password reset minimal 10 karakter bray.' });
    }

    try {
        const users = await loadUsers();
        const userIndex = users.findIndex((entry) => entry.username === username);

        if (userIndex === -1) {
            return res.status(404).json({ status: 'error', message: 'User nggak ketemu.' });
        }

        users[userIndex] = {
            ...users[userIndex],
            password: await buildPasswordRecord(newPassword)
        };

        await saveUsers(users);

        return res.json({ status: 'success', message: `Password user ${username} berhasil direset.` });
    } catch (error) {
        console.error('Reset user password error:', error);
        return res.status(500).json({ status: 'error', message: 'Gagal reset password user.' });
    }
});

app.get('/dashboard', requireAuth, (req, res) => res.sendFile(DASHBOARD_PAGE));
app.get('/api/me', requireAuth, (req, res) => {
    res.json({
        username: req.session.username,
        role: req.session.role
    });
});

app.post('/upload-chunk', requireAuth, requireRole('admin'), (req, res) => {
    upload.single('chunk')(req, res, async (err) => {
        if (err) {
            console.error('❌ Multer Error:', err.message);
            return res.status(400).json({ status: 'error', message: err.message });
        }

        try {
            if (!req.file) {
                return res.status(400).json({ status: 'error', message: 'Mana filenya bray?' });
            }

            const safeFilename = sanitizeFilename(req.body.filename);
            const chunkIndex = Number.parseInt(req.body.chunkIndex, 10);
            const totalChunks = Number.parseInt(req.body.totalChunks, 10);

            if (!safeFilename || Number.isNaN(chunkIndex) || Number.isNaN(totalChunks) || totalChunks < 1 || chunkIndex < 0) {
                await fs.remove(req.file.path);
                return res.status(400).json({ status: 'error', message: 'Payload upload ada yang ngaco.' });
            }

            const chunkPath = req.file.path;
            const finalDir = path.join(__dirname, 'uploads', safeFilename);
            const chunkFile = path.join(finalDir, `${chunkIndex}`);

            await fs.ensureDir(finalDir);
            await fs.move(chunkPath, chunkFile, { overwrite: true });

            const files = await fs.readdir(finalDir);
            console.log(`📦 [${safeFilename}] Chunk received: ${chunkIndex + 1}/${totalChunks}`);

            if (files.length === totalChunks) {
                console.log(`🧵 [${safeFilename}] Mulai proses jahit video...`);
                const finalPath = safeCompletedFile(safeFilename);
                await fs.ensureDir(path.dirname(finalPath));

                const sortedChunks = files.sort((a, b) => Number.parseInt(a, 10) - Number.parseInt(b, 10));

                if (await fs.pathExists(finalPath)) {
                    await fs.remove(finalPath);
                }

                for (const chunk of sortedChunks) {
                    const chunkData = await fs.readFile(path.join(finalDir, chunk));
                    await fs.appendFile(finalPath, chunkData);
                }

                console.log(`✅ [${safeFilename}] Jahit video kelar bray!`);
                await fs.remove(finalDir);

                return res.json({ status: 'completed', url: `/download/${encodeURIComponent(safeFilename)}` });
            }

            return res.json({ status: 'chunk_received', chunkIndex });
        } catch (error) {
            console.error('🔥 Error Pas Upload:', error);
            return res.status(500).json({ status: 'error', message: 'Server oleng bray! Cek console server.' });
        }
    });
});

app.get('/files', requireAuth, async (req, res) => {
    const dir = path.join(__dirname, 'uploads', 'completed');
    if (!(await fs.pathExists(dir))) return res.json([]);
    const files = await fs.readdir(dir);
    return res.json(files);
});

app.get('/download/:filename', requireAuth, async (req, res) => {
    const file = safeCompletedFile(req.params.filename);
    if (!(await fs.pathExists(file))) {
        return res.status(404).json({ status: 'error', message: 'File nggak ketemu bray.' });
    }

    return res.download(file);
});

app.get('/view/:filename', requireAuth, async (req, res) => {
    const file = safeCompletedFile(req.params.filename);
    if (!(await fs.pathExists(file))) {
        return res.status(404).json({ status: 'error', message: 'File nggak ketemu bray.' });
    }

    return res.sendFile(file);
});

app.get('/embed/:filename', requireAuth, (req, res) => {
    const filename = sanitizeFilename(req.params.filename);
    const escapedTitle = filename.replace(/"/g, '&quot;');
    const videoUrl = `/view/${encodeURIComponent(filename)}`;

    res.send(`
        <!DOCTYPE html>
        <html lang="id">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>Embed - ${escapedTitle}</title>
            <script src="https://cdn.fluidplayer.com/v3/current/fluidplayer.min.js"></script>
            <style>
                body, html { margin: 0; padding: 0; width: 100%; height: 100%; overflow: hidden; background: #000; }
                .video-container { width: 100%; height: 100vh; }
                .fluid_video_wrapper { height: 100% !important; }
            </style>
        </head>
        <body>
            <div class="video-container">
                <video id="video-player">
                    <source src="${videoUrl}" type="video/mp4">
                </video>
            </div>
            <script>
                fluidPlayer('video-player', {
                    layoutControls: {
                        fillToContainer: true,
                        primaryColor: '#bc13fe',
                        autoPlay: false,
                        playButtonShowing: true,
                        playPauseAnimation: true,
                        keyboardControl: true,
                        allowDownload: true,
                        playbackRateEnabled: true,
                        allowTheatre: true
                    }
                });
            </script>
        </body>
        </html>
    `);
});

app.delete('/delete/:filename', requireAuth, requireRole('admin'), async (req, res) => {
    try {
        const file = safeCompletedFile(req.params.filename);
        if (await fs.pathExists(file)) {
            await fs.remove(file);
            return res.json({ status: 'success', message: 'udah di delete' });
        }

        return res.status(404).json({ status: 'error', message: 'File not found' });
    } catch (err) {
        return res.status(500).json({ status: 'error', message: err.message });
    }
});

fs.ensureDirSync(path.join(__dirname, 'data'));
fs.ensureDirSync(path.join(__dirname, 'views'));
fs.ensureDirSync(path.join(__dirname, 'uploads', 'temp'));
fs.ensureDirSync(path.join(__dirname, 'uploads', 'completed'));

setInterval(() => {
    const now = Date.now();
    for (const [token, session] of sessions.entries()) {
        if (session.expiresAt < now) {
            sessions.delete(token);
        }
    }
}, 1000 * 60 * 10).unref();

const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
    console.log(`🚀 Server lari kencang di http://localhost:${PORT}`);
});
