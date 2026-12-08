'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');

function loadKeys() {
    const file = path.join(os.homedir(), '.vulsdetector', 'keys.env');
    const loaded = [];
    if (!fs.existsSync(file)) { return { loaded }; }
    for (const raw of fs.readFileSync(file, 'utf8').split(/\r?\n/)) {
        const line = raw.trim();
        if (!line || line.startsWith('#')) { continue; }
        const eq = line.indexOf('=');
        if (eq <= 0) { continue; }
        const name = line.slice(0, eq).trim();
        let value = line.slice(eq + 1).trim();
        if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) { value = value.slice(1, -1); }
        if (!process.env[name]) { process.env[name] = value; loaded.push(name); }
    }
    return { loaded };
}

module.exports = { loadKeys };
