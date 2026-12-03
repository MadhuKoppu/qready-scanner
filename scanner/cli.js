#!/usr/bin/env node
/* Q-Ready CLI: walks a directory, scans it, writes reports and GitHub Actions output.
 * Uses only Node.js built-ins.
 *
 * node scanner/cli.js [--path .] [--fail-on critical|high|medium|low|none]
 *                     [--out qready-out] [--ignore-file .qreadyignore|none] [--max-annotations 25] [--name my-app]
 */
'use strict';
const fs = require('fs');
const path = require('path');
const Q = require('./core.js');

function args(argv) {
  const o = { path: '.', 'fail-on': 'critical', out: 'qready-out', 'ignore-file': '.qreadyignore', 'max-annotations': '25', name: '' };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '-h' || a === '--help') o.help = true;
    else if (a.startsWith('--')) {
      const [k, v] = a.slice(2).split('=');
      o[k] = v !== undefined ? v : argv[++i];
    }
  }
  return o;
}

const SKIP_DIRS = new Set(['.git', 'node_modules', 'vendor', 'dist', 'build', '.venv', 'venv', '__pycache__', 'target', '.next', 'coverage', '.idea', '.vscode']);
const SKIP_EXT = /\.(png|jpe?g|gif|webp|ico|svg|pdf|zip|gz|tgz|7z|rar|jar|war|class|exe|dll|so|dylib|bin|woff2?|ttf|eot|mp[34]|mov|avi|lock|min\.js|map)$/i;
const MAX_BYTES = 1024 * 1024;

function globToRe(g) {
  let s = g.trim().replace(/\\/g, '/');
  const dir = s.endsWith('/');
  if (dir) s = s.slice(0, -1);
  const anchored = s.startsWith('/') || s.includes('/');
  s = s.replace(/^\//, '');
  const body = s.split('**').map((p) => p.replace(/[.+^${}()|[\]]/g, '\\$&').replace(/\*/g, '[^/]*').replace(/\?/g, '[^/]')).join('.*');
  return new RegExp((anchored ? '^' : '(^|/)') + body + (dir ? '(/|$)' : '($|/)'));
}

function loadIgnores(file) {
  if (!file || file === 'none' || !fs.existsSync(file)) return [];
  return fs.readFileSync(file, 'utf8').split(/\r?\n/).filter((l) => l.trim() && !l.trim().startsWith('#')).map(globToRe);
}

function walk(root, ignores, outDir) {
  const files = [];
  let skipped = 0;
  const stack = [root];
  while (stack.length) {
    const dir = stack.pop();
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { continue; }
    for (const e of entries) {
      const abs = path.join(dir, e.name);
      const rel = path.relative(process.cwd(), abs).split(path.sep).join('/');
      if (ignores.some((re) => re.test(rel))) continue;
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name) && path.resolve(abs) !== outDir) stack.push(abs);
      } else if (e.isFile()) {
        if (SKIP_EXT.test(e.name)) { skipped++; continue; }
        const st = fs.statSync(abs);
        if (st.size > MAX_BYTES) { skipped++; continue; }
        const buf = fs.readFileSync(abs);
        if (buf.subarray(0, 8000).includes(0)) { skipped++; continue; }
        files.push({ path: rel, text: buf.toString('utf8') });
      }
    }
  }
  files.sort((a, b) => (a.path < b.path ? -1 : 1));
  return { files, skipped };
}

const esc = (s) => String(s).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
const escProp = (s) => esc(s).replace(/:/g, '%3A').replace(/,/g, '%2C');

function main() {
  const o = args(process.argv.slice(2));
  if (o.help) {
    console.log('Usage: node scanner/cli.js [--path .] [--fail-on critical|high|medium|low|none] [--out qready-out] [--ignore-file .qreadyignore|none] [--name app]');
    return 0;
  }
  const root = path.resolve(o.path);
  if (!fs.existsSync(root)) { console.error('Q-Ready: path not found: ' + o.path); return 2; }
  const outDir = path.resolve(o.out);
  const { files, skipped } = walk(root, loadIgnores(o['ignore-file']), outDir);
  const report = Q.buildReport(files, { name: o.name || path.basename(root) });
  const md = Q.toMarkdown(report);

  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(path.join(outDir, 'report.json'), JSON.stringify(report, null, 2));
  fs.writeFileSync(path.join(outDir, 'cbom.json'), JSON.stringify(Q.toCBOM(report), null, 2));
  fs.writeFileSync(path.join(outDir, 'qready.sarif'), JSON.stringify(Q.toSarif(report), null, 2));
  fs.writeFileSync(path.join(outDir, 'qready-report.md'), md + '\n');

  const c = report.summary.counts;
  const tty = process.stdout.isTTY;
  const col = (n, s) => (tty ? '\x1b[' + n + 'm' + s + '\x1b[0m' : s);
  const tint = { critical: 31, high: 33, medium: 35, low: 90, safe: 32 };
  console.log(col(1, 'Q-Ready ' + Q.VERSION) + '  score ' + col(1, report.score + '/100') + ' (grade ' + report.grade + ')');
  console.log(report.filesScanned + ' files scanned, ' + skipped + ' skipped (binary/large). ' +
    'critical ' + c.critical + ', high ' + c.high + ', medium ' + c.medium + ', low ' + c.low + ', pqc-ready ' + c.safe);
  for (const f of report.findings.filter((x) => x.risk !== 'safe').slice(0, 40)) {
    console.log('  ' + col(tint[f.risk], f.risk.padEnd(8)) + ' ' + (f.file + ':' + f.line).padEnd(44) + ' ' + f.name);
  }
  if (report.summary.total > 40) console.log('  ... ' + (report.summary.total - 40) + ' more in ' + path.relative(process.cwd(), outDir) + '/report.json');
  console.log('Reports written to ' + (path.relative(process.cwd(), outDir) || '.'));

  // GitHub Actions integration (no toolkit needed: plain files and workflow commands).
  if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, md + '\n');
  if (process.env.GITHUB_OUTPUT) {
    fs.appendFileSync(process.env.GITHUB_OUTPUT, ['score=' + report.score, 'grade=' + report.grade, 'critical=' + c.critical,
      'high=' + c.high, 'total=' + report.summary.total].join('\n') + '\n');
  }
  if (process.env.GITHUB_ACTIONS === 'true') {
    const max = parseInt(o['max-annotations'], 10) || 0;
    for (const f of report.findings.filter((x) => x.risk !== 'safe').slice(0, max)) {
      const kind = f.risk === 'critical' || f.risk === 'high' ? 'error' : 'warning';
      console.log('::' + kind + ' file=' + escProp(f.file) + ',line=' + f.line + ',title=' + escProp('Q-Ready ' + f.id + ': ' + f.name) + '::' + esc(f.why + ' Fix: ' + f.fix));
    }
  }

  const level = String(o['fail-on']).toLowerCase();
  if (level !== 'none') {
    const limit = Q.RISKS.indexOf(level);
    if (limit < 0) { console.error('Q-Ready: unknown --fail-on value "' + level + '"'); return 2; }
    const bad = report.findings.filter((f) => f.risk !== 'safe' && Q.RISKS.indexOf(f.risk) <= limit).length;
    if (bad) { console.error('Q-Ready: ' + bad + ' finding(s) at or above "' + level + '". Failing the build.'); return 1; }
  }
  return 0;
}

process.exitCode = main();
