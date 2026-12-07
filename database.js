const { DatabaseSync } = require('node:sqlite');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const secure = process.argv.includes('--secure');

const directory = path.join(__dirname, 'database');

fs.mkdirSync(directory, { recursive: true });

const db = new DatabaseSync(
    path.join(
        directory,
        secure ? 'secure.sqlite' : 'vulnerable.sqlite'
    )
);

function hashPassword(password) {
    const salt = crypto.randomBytes(16).toString('hex');

    const hash = crypto.scryptSync(
        password, salt, 64,
        { N: 32768, r: 8, p: 3, maxmem: 67108864 }
    ).toString('hex');

    return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
    const [salt, hash] = stored.split(':');

    const calculated = crypto.scryptSync(
        password, salt, 64,
        { N: 32768, r: 8, p: 3, maxmem: 67108864 }
    );

    return crypto.timingSafeEqual(
        Buffer.from(hash, 'hex'),
        calculated
    );
}

db.exec(`
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL
    )
`);

db.prepare(`
    INSERT OR IGNORE INTO users (username, password)
    VALUES (?, ?)
`).run(
    'alice',
    secure
        ? hashPassword('LabOnly!2026')
        : 'LabOnly!2026'
);

module.exports = {
    db,
    secure,
    hashPassword,
    verifyPassword
};
