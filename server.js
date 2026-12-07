const express = require('express');
const crypto = require('node:crypto');
const path = require('node:path');

const {
    db,
    secure,
    hashPassword,
    verifyPassword
} = require('./database');

const app = express();
const PORT = secure ? 3001 : 3000;

const sessions = new Map();
const attempts = new Map();

const dummyHash = secure
    ? hashPassword(crypto.randomBytes(32).toString('hex'))
    : null;

app.use(express.urlencoded({
    extended: false,
    limit: '4kb'
}));

app.use(express.static(
    path.join(__dirname, 'public')
));

if (secure) {
    app.disable('x-powered-by');

    app.use((req, res, next) => {
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.setHeader('X-Frame-Options', 'DENY');
        res.setHeader('Cache-Control', 'no-store');

        res.setHeader(
            'Content-Security-Policy',
            "default-src 'none'; style-src 'self'; " +
            "form-action 'self'; frame-ancestors 'none'"
        );

        next();
    });
}
function escapeHTML(value) {
    return String(value)
        .replaceAll('&', '&amp;')
        .replaceAll('<', '&lt;')
        .replaceAll('>', '&gt;')
        .replaceAll('"', '&quot;')
        .replaceAll("'", '&#39;');
}

function renderLogin(message = '') {
    const output = secure
        ? escapeHTML(message)
        : message;

    return `
        <!DOCTYPE html>
        <html lang="en">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport"
                  content="width=device-width, initial-scale=1">
            <title>Login Security Audit</title>
            <link rel="stylesheet" href="/style.css">
        </head>

        <body>
            <main class="card">
                <h1>Login Security Audit</h1>

                <p class="${secure ? 'secure' : 'vulnerable'}">
                    ${secure
                        ? 'Secure Environment'
                        : 'Vulnerable Environment'}
                </p>

                <p>NV ProjectLab</p>

                <form method="POST" action="/login">
                    <label>Username</label>
                    <input name="username"
                           autocomplete="username"
                           required>

                    <label>Password</label>
                    <input name="password"
                           type="password"
                           autocomplete="current-password"
                           required>

                    <button type="submit">
                        Sign in
                    </button>
                </form>

                <div class="message">${output}</div>
            </main>
        </body>
        </html>
    `;
}

app.get('/', (req, res) => {
    const notice = typeof req.query.notice === 'string'
        ? req.query.notice.slice(0, 200)
        : '';

    res.send(renderLogin(notice));
});
const WINDOW = 60 * 1000;

function getAttempt(key) {
    const record = attempts.get(key);

    if (!record || record.expires < Date.now()) {
        attempts.delete(key);
        return 0;
    }

    return record.count;
}

function addAttempt(key) {
    const count = getAttempt(key);

    attempts.set(key, {
        count: count + 1,
        expires: attempts.get(key)?.expires
            || Date.now() + WINDOW
    });
}

setInterval(() => {
    for (const [key, record] of attempts) {
        if (record.expires < Date.now()) {
            attempts.delete(key);
        }
    }
}, WINDOW).unref();
app.post('/login', (req, res) => {
    const { username, password } = req.body || {};

    if (
        typeof username !== 'string' ||
        typeof password !== 'string' ||
        username.length > 100 ||
        password.length > 256
    ) {
        return res.status(400).send(
            renderLogin('Invalid input')
        );
    }

    const account = username.trim().toLowerCase();

    const accountKey = `account:${account}`;
    const ipKey = `ip:${req.ip}`;

    if (secure && (
        getAttempt(accountKey) >= 5 ||
        getAttempt(ipKey) >= 20
    )) {
        res.setHeader('Retry-After', '60');

        return res.status(429).send(
            renderLogin('Please try again later')
        );
    }

    let user;
    let valid;

    if (secure) {
        user = db.prepare(
            'SELECT * FROM users WHERE username = ?'
        ).get(account);

        valid = verifyPassword(
            password,
            user ? user.password : dummyHash
        ) && Boolean(user);

    } else {
        try {
            user = db.prepare(
                `SELECT * FROM users
                 WHERE username = '${username}'`
            ).get();

        } catch {
            return res.status(400).send(
                renderLogin('SQL query error')
            );
        }

        if (!user) {
            return res.status(401).send(
                renderLogin('User not found: ' + username)
            );
        }

        valid = user.password === password;
    }

    if (!valid) {
        if (secure) {
            addAttempt(accountKey);
            addAttempt(ipKey);
        }

        return res.status(401).send(
            renderLogin(
                secure
                    ? 'Invalid username or password'
                    : 'Incorrect password'
            )
        );
    }

    if (secure) {
        attempts.delete(accountKey);
    }

    const token = secure
        ? crypto.randomBytes(32).toString('hex')
        : String(user.id);

    sessions.set(token, {
        username: user.username,
        expires: Date.now() + 30 * 60 * 1000
    });

    res.cookie('session', token, {
        httpOnly: secure,
        sameSite: secure ? 'lax' : undefined,
        secure: false,
        maxAge: secure ? 30 * 60 * 1000 : undefined
    });

    res.redirect('/dashboard');
});
function getToken(req) {
    const match = (req.headers.cookie || '')
        .match(/(?:^|;\s*)session=([a-f0-9]+)/);

    return match ? match[1] : null;
}

app.get('/dashboard', (req, res) => {
    const token = getToken(req);
    const session = sessions.get(token);

    if (!session) {
        return res.redirect('/');
    }

    if (secure && session.expires < Date.now()) {
        sessions.delete(token);
        return res.redirect('/');
    }

    res.send(`
        <h1>Welcome, ${escapeHTML(session.username)}</h1>

        <p>Authentication successful.</p>

        <form action="/logout" method="POST">
            <button>Logout</button>
        </form>
    `);
});

app.post('/logout', (req, res) => {
    sessions.delete(getToken(req));
    res.clearCookie('session', {
        httpOnly: secure,
        sameSite: secure ? 'lax' : undefined
    });

    res.redirect('/');
});

app.listen(PORT, '127.0.0.1', () => {
    console.log(
        `${secure ? 'Secure' : 'Vulnerable'} server`
    );

    console.log(`http://127.0.0.1:${PORT}`);
});
