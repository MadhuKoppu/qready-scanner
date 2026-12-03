// Builds the static GitHub Pages site into _site/ using only Node built-ins.
//   node scripts/build-site.js   then open _site/index.html
'use strict';
const fs = require('fs');
const path = require('path');

const root = path.join(__dirname, '..');
const out = path.join(root, '_site');
const sampleDir = path.join(root, 'samples', 'vulnerable-app');

fs.rmSync(out, { recursive: true, force: true });
fs.mkdirSync(out, { recursive: true });

fs.copyFileSync(path.join(root, 'web', 'index.html'), path.join(out, 'index.html'));
fs.copyFileSync(path.join(root, 'scanner', 'core.js'), path.join(out, 'core.js'));

const samples = [];
(function walk(dir) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const abs = path.join(dir, e.name);
    if (e.isDirectory()) walk(abs);
    else samples.push({ path: path.relative(path.join(root, 'samples'), abs).split(path.sep).join('/'), text: fs.readFileSync(abs, 'utf8') });
  }
})(sampleDir);
samples.sort((a, b) => (a.path < b.path ? -1 : 1));
fs.writeFileSync(path.join(out, 'samples.js'), 'window.QREADY_SAMPLES = ' + JSON.stringify(samples) + ';\n');
fs.writeFileSync(path.join(out, '.nojekyll'), '');

console.log('Built _site/ with ' + samples.length + ' sample files.');
