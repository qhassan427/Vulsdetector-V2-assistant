'use strict';
const fs = require('node:fs');
const path = require('node:path');
const source = path.resolve(__dirname, '../../../tools/kaggle-feasibility');
const target = path.resolve(__dirname, '../resources/kaggle');
const files = {
    'notebook-entry.py': 'notebook-entry.py',
    'model-lock.json': 'model-lock.json',
    'runtime-download-lock.json': 'runtime-lock.json',
    'acceptance-gates.json': 'acceptance-gates.json',
    'EXTENSION_SETUP.md': 'SETUP.md',
    'preflight.example.json': 'preflight.example.json'
};
fs.mkdirSync(target, { recursive: true });
for (const [name, destination] of Object.entries(files)) {
    const file = path.join(source, name);
    if (fs.existsSync(file)) { fs.copyFileSync(file, path.join(target, destination)); }
    else if (!fs.existsSync(path.join(target, destination))) { throw new Error(`Missing Kaggle resource: ${name}`); }
}
if (!fs.readFileSync(path.join(target, 'notebook-entry.py'), 'utf8').includes('VULSDETECTOR_CONFIGURATION')) {
    throw new Error('Rebuild the configurable Kaggle notebook bundle before packaging.');
}
