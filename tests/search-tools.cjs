'use strict';

// Tests for native grep & glob (single rg engine, unified policy, A1-A7 regressions).
// Run: node tests/search-tools.cjs

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const childProcess = require('node:child_process');
const { EventEmitter } = require('node:events');

const root = path.resolve(__dirname, '..');
const Search = require(path.join(root, 'desktop', 'search.js'));
const RulesMain = require(path.join(root, 'desktop', 'rules.js'));

const HEAVY = new Set(['node_modules', '.git', 'dist', 'build']);
let passed = 0, failed = 0, skipped = 0;

async function check(name, fn) {
 try {
  await fn();
  passed += 1;
 } catch (error) {
  failed += 1;
  console.error(`FAIL: ${name}\n  ${error.stack || error.message}`);
 }
}

function makeTempTree(files) {
 const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'og-search-'));
 for (const [rel, content] of Object.entries(files)) {
  const full = path.join(dir, rel);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content);
 }
 return dir;
}

function baseCtx(dir, extra = {}) {
 return {
  cwd: dir,
  targetDir: dir,
  targetFile: null,
  targetIsProtected: false,
  HEAVY,
  isProtectedPath: Search.isProtectedPath,
  ...extra,
 };
}

function loadRendererScript(file, sandbox) {
 const code = fs.readFileSync(path.join(root, file), 'utf8');
 vm.runInNewContext(code, sandbox, { filename: file });
}

(async () => {
 const rg = await Search.findRipgrep();
 const mockRg = rg || 'mock-rg';
 async function checkRg(name, fn) {
  if (!rg) { skipped += 1; return; }
  return check(name, fn);
 }

 // Inspect rg itself: a renderer or post-filter hiding a forbidden hit cannot satisfy these checks.
 function rawPaths(engine, ctx, expected = ['ok.js']) {
  const grep = engine.buildRgGrepArgs({ pattern: 'FIXTURE', output_mode: 'files', case_sensitive: true }, ctx, '.');
  const glob = engine.buildRgGlobArgs({ hidden: true, no_ignore: true }, ctx);
  for (const args of [grep, glob]) {
   const output = childProcess.execFileSync(rg, args, { cwd: ctx.targetDir, encoding: 'utf8', windowsHide: true });
   assert.deepEqual(output.split('\0').filter(Boolean).map(file => path.normalize(file)).sort(), expected);
  }
 }

 function searchModule(platform, spawn = childProcess.spawn) {
  const sandbox = { module: { exports: {} }, process: { platform, env: process.env }, Buffer, setTimeout, clearTimeout, setImmediate,
   __dirname: path.join(root, 'desktop'),
   require: id => id === 'node:child_process' ? { ...childProcess, spawn } : require(id) };
  loadRendererScript('desktop/search.js', sandbox);
  return sandbox.module.exports;
 }

 function streamEngine(items, { code = 0, stderr = '', error = null, delay = 0, stall = false, batch = false } = {}) {
  const spawn = () => {
   const child = new EventEmitter();
   child.stdout = new EventEmitter();
   child.stderr = new EventEmitter();
   child.stdout.setEncoding = () => {};
   child.stderr.setEncoding = () => {};
   child.kill = () => { child.killed = true; setImmediate(() => child.emit('close', null)); };
   setTimeout(() => {
    if (error) { child.emit('error', error); return; }
    if (stderr) child.stderr.emit('data', stderr);
    if (batch) child.stdout.emit('data', items.join('\0') + '\0');
    else for (const item of items) {
     if (child.killed) break;
     child.stdout.emit('data', `${item}\0`);
    }
    if (typeof stall === 'function') stall(child);
    else if (!stall && !child.killed) child.emit('close', code);
   }, delay);
   return child;
  };
  const mod = searchModule(process.platform, spawn);
  return {
   ...mod,
   grepFiles: (params, ctx = {}) => mod.grepFiles(params, Object.prototype.hasOwnProperty.call(ctx, 'rgPath') ? ctx : { ...ctx, rgPath: mockRg }),
   globFiles: (params, ctx = {}) => mod.globFiles(params, Object.prototype.hasOwnProperty.call(ctx, 'rgPath') ? ctx : { ...ctx, rgPath: mockRg }),
  };
 }

 function sizedBuffer(size, marker) {
  const head = Buffer.from(`${marker}\n`);
  assert.ok(size > head.length);
  const line = Buffer.from('x\n');
  const parts = [head];
  for (let left = size - head.length; left > 0; left -= line.length) {
   parts.push(left >= line.length ? line : line.subarray(0, left));
  }
  const out = Buffer.concat(parts);
  assert.equal(out.length, size);
  return out;
 }

 function globPaths(result) {
  return result.text.split(/\r?\n/).filter(line => line && !line.startsWith('('));
 }

 function legacyGlobResult(stream, limit, scanCap, allowed) {
  const found = [];
  let capped = false;
  for (const file of stream) {
   if (!allowed(file)) continue;
   if (found.length >= scanCap) { capped = true; break; }
   found.push(file);
  }
  found.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return {
   shown: found.slice(0, limit),
   hasMore: capped || found.length > limit,
   capped,
  };
 }

 await checkRg('rg excludes physical and logical subtrees through a junction or symlink root', async () => {
  const dir = makeTempTree({ 'real/ok.js': 'FIXTURE', 'real/restricted/a.js': 'FIXTURE', 'real/local/b.js': 'FIXTURE',
   'real/store/c.js': 'FIXTURE', 'real/chats/other/d.js': 'FIXTURE' });
  try {
   const real = fs.realpathSync(path.join(dir, 'real')), alias = path.join(dir, 'alias');
   fs.symlinkSync(real, alias, process.platform === 'win32' ? 'junction' : 'dir');
   const scope = { denyFolders: [path.join(alias, 'local')], denyFoldersReal: [path.join(real, 'restricted')],
    privateRootReal: path.join(real, 'store'), chatsRootReal: path.join(real, 'chats') };
   const ctx = baseCtx(alias, { physical: fs.realpathSync, scope });
   rawPaths(Search, ctx);
   assert.equal((await Search.grepFiles({ pattern: 'FIXTURE' }, ctx)).shown, 1);
   assert.equal((await Search.globFiles({ pattern: '*' }, ctx)).text, 'ok.js');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
 });

 await checkRg('rg projects both root spellings before traversal with a simulated physical root', async () => {
  const dir = makeTempTree({ 'ok.js': 'FIXTURE', 'local/a.js': 'FIXTURE', 'restricted/b.js': 'FIXTURE',
   'store/c.js': 'FIXTURE', 'chats/other/d.js': 'FIXTURE' });
  try {
   const real = dir + '-physical';
   const scope = { denyFolders: [path.join(dir, 'local')], denyFoldersReal: [path.join(real, 'restricted')],
    privateRootReal: path.join(real, 'store'), chatsRootReal: path.join(real, 'chats') };
   const ctx = baseCtx(dir, { physical: f => path.resolve(real, path.relative(dir, f)), scope });
   rawPaths(Search, ctx);
   assert.equal((await Search.grepFiles({ pattern: 'FIXTURE' }, ctx)).shown, 1);
   assert.equal((await Search.globFiles({ pattern: '*' }, ctx)).text, 'ok.js');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
 });

 await checkRg('Linux rg exclusions fold protected names even with hidden and no_ignore', () => {
  const dir = makeTempTree({ '.ENV': 'FIXTURE', '.SsH/config': 'FIXTURE', 'cert.PeM': 'FIXTURE',
   'CrEdEnTiAlS.json': 'FIXTURE', 'ok.js': 'FIXTURE' });
  try { rawPaths(searchModule('linux'), baseCtx(dir)); }
  finally { fs.rmSync(dir, { recursive: true, force: true }); }
 });

 await checkRg('own-chat access keeps sibling files visible and never reopens denied or protected descendants', async () => {
  const dir = makeTempTree({
   'outside.js': 'FIXTURE',
   'chats/stray.js': 'FIXTURE',
   'chats/mine/ok.js': 'FIXTURE',
   'chats/mine/.ENV': 'FIXTURE',
   'chats/mine/closed/a.js': 'FIXTURE',
   'chats/other/b.js': 'FIXTURE',
  });
  try {
   const chatsRoot = path.join(dir, 'chats');
   const scope = { chatsRoot, ownChat: 'mine', denyFolders: [path.join(chatsRoot, 'mine', 'closed')] };
   rawPaths(Search, baseCtx(dir, { scope }), [path.join('chats', 'mine', 'ok.js'), 'outside.js']);
   fs.writeFileSync(path.join(chatsRoot, 'mine', '.gitignore'), 'ignored.js\n');
   fs.writeFileSync(path.join(chatsRoot, 'mine', 'ignored.js'), 'FIXTURE');
   const gr = await Search.grepFiles({ pattern: 'FIXTURE', output_mode: 'files' }, baseCtx(dir, { scope }));
   assert.equal(gr.shown, 2);
   assert.match(gr.text, /outside\.js/);
   assert.match(gr.text, /chats\/mine\/ok\.js/);
   assert.doesNotMatch(gr.text, /ignored\.js|other\/b\.js|stray\.js/);
   const gl = await Search.globFiles({ pattern: '**/*.js' }, baseCtx(dir, { scope }));
   assert.deepEqual(gl.text.split('\n').sort(), ['chats/mine/ok.js', 'outside.js']);
   const ctx = baseCtx(dir, { scope, physical() { throw new Error('unresolved'); } });
   assert.equal(Search.withinScope(dir, scope, ctx), false);
   assert.throws(() => Search.buildRgGlobArgs({}, ctx), /unresolved/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
 });

 await check('rg path.bytes marks empty and mixed content results incomplete', async () => {
  const match = file => JSON.stringify({ type: 'match', data: { path: file, line_number: 1, lines: { text: 'FIXTURE\n' } } });
  const bytes = match({ bytes: Buffer.from([255, 46, 106, 115]).toString('base64') });
  for (const mixed of [false, true]) {
   const output = mixed ? bytes + '\n' + match({ text: 'ok.js' }) : bytes;
   const engine = searchModule(process.platform, () => childProcess.spawn(process.execPath,
    ['-e', 'process.stdout.write(' + JSON.stringify(output) + ')'], { windowsHide: true }));
   const result = await engine.grepFiles({ pattern: 'FIXTURE' }, baseCtx(root, { rgPath: mockRg }));
   assert.equal(result.status, 'partial');
   assert.equal(result.incomplete, true);
   assert.equal(result.empty, false);
   assert.equal(result.total, null);
   assert.equal(result.shown, mixed ? 1 : 0);
   assert.match(result.text, /Incomplete result/);
   if (mixed) assert.match(result.text, /ok\.js/);
  }
 });

 await check('clipSafe preserves surrogate pairs and trims CRLF', () => {
  assert.equal(Search.clipSafe('hello\r\n'), 'hello');
  const emoji = 'a😀b';
  const clipped = Search.clipSafe(emoji, 3);
  assert.ok(!/[\uD800-\uDBFF]$/.test(clipped.slice(0, -1)));
 });

 await check('null-byte parameters are rejected before spawning rg', async () => {
  const dir = makeTempTree({ 'a.js': 'hello\n' });
  try {
   const g1 = await Search.grepFiles({ pattern: 'a\0b' }, baseCtx(dir));
   assert.ok(g1.error && /null byte/i.test(g1.error));
   const g2 = await Search.globFiles({ pattern: '*.js\0' }, baseCtx(dir));
   assert.ok(g2.error && /null byte/i.test(g2.error));
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
 });

 await check('offset > 0 is explicitly rejected with guidance', async () => {
  const dir = makeTempTree({ 'a.js': 'hello\n' });
  try {
   const g1 = await Search.grepFiles({ pattern: 'hello', offset: 5 }, baseCtx(dir));
   assert.ok(g1.error && /offset/i.test(g1.error));
   const g2 = await Search.globFiles({ pattern: '*.js', offset: 1 }, baseCtx(dir));
   assert.ok(g2.error && /offset/i.test(g2.error));
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
 });

 await checkRg('grep content, files, count, literal, case_sensitive, type, multiline, context', async () => {
  const dir = makeTempTree({
   'src/app.js': 'line1\nconst FooBar = 1;\nline3\nmulti(\n  arg1\n);\n',
   'src/readme.md': 'const foobar = 2;\n',
   'src/empty.txt': '',
  });
  try {
   const content = await Search.grepFiles({ pattern: 'FooBar', context: 1 }, baseCtx(dir));
   assert.equal(content.status, 'ok');
   assert.equal(content.shown, 1);
   assert.equal(content.total, 1);
   assert.equal(content.hasMore, false);
   assert.match(content.text, /src\/app\.js/);
   assert.match(content.text, /Line 2: const FooBar = 1;/);
   assert.match(content.text, /1- line1/);
   assert.match(content.text, /3- line3/);

   const ci = await Search.grepFiles({ pattern: 'foobar', case_sensitive: false, output_mode: 'files' }, baseCtx(dir));
   assert.equal(ci.status, 'ok');
   assert.equal(ci.shown, 2);
   assert.match(ci.text, /src\/app\.js/);
   assert.match(ci.text, /src\/readme\.md/);

   const byType = await Search.grepFiles({ pattern: 'foobar', case_sensitive: false, type: 'js', output_mode: 'count' }, baseCtx(dir));
   assert.equal(byType.status, 'ok');
   assert.equal(byType.shown, 1);
   assert.match(byType.text, /src\/app\.js: 1/);

   const lit = await Search.grepFiles({ pattern: 'multi(', literal: true }, baseCtx(dir));
   assert.equal(lit.shown, 1);

   const multi = await Search.grepFiles({ pattern: 'multi\\(\\s+arg1', multiline: true }, baseCtx(dir));
   assert.equal(multi.shown, 1);

   // A6: 0-byte empty file does not produce a phantom Line 1 for ^$
   const emptyFile = path.join(dir, 'src', 'empty.txt');
   const emptyRes = await Search.grepFiles({ pattern: '^$', path: 'src/empty.txt' }, baseCtx(path.dirname(emptyFile), { cwd: dir, targetFile: emptyFile }));
   assert.equal(emptyRes.status, 'ok');
   assert.equal(emptyRes.shown, 0);
   assert.equal(emptyRes.empty, true);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
 });

 await checkRg('protected paths and user --glob .env* cannot leak secrets', async () => {
  const dir = makeTempTree({
   '.env': 'SECRET_TOKEN=topsecret\n',
   '.env.local': 'SECRET_TOKEN=local\n',
   'cert.pem': 'SECRET_TOKEN=pem\n',
   'node_modules/pkg/index.js': 'SECRET_TOKEN=nm\n',
   'src/ok.js': 'const x = "SECRET_TOKEN";\n',
  });
  try {
   const g1 = await Search.grepFiles({ pattern: 'SECRET_TOKEN', include: '.env*' }, baseCtx(dir));
   assert.equal(g1.shown, 0);
   assert.doesNotMatch(g1.text, /topsecret|local/);

   const g2 = await Search.grepFiles({ pattern: 'SECRET_TOKEN' }, baseCtx(dir));
   assert.equal(g2.shown, 1);
   assert.match(g2.text, /src\/ok\.js/);
   assert.doesNotMatch(g2.text, /\.env|cert\.pem|node_modules/);

   const gl = await Search.globFiles({ pattern: '*', hidden: true, no_ignore: true }, baseCtx(dir));
   assert.doesNotMatch(gl.text, /\.env|cert\.pem|node_modules/);
   assert.match(gl.text, /src\/ok\.js/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
 });

 await checkRg('A2: deny folder named ..foo inside targetDir is excluded in rg args AND post-filter', async () => {
  const dir = makeTempTree({
   '..secret/a.js': 'NEEDLE_A2\n',
   'normal/b.js': 'NEEDLE_A2\n',
  });
  try {
   const denyDir = path.join(dir, '..secret');
   const scope = { denyFolders: [denyDir], denyFoldersReal: [denyDir], denyAll: false, denyUnsupported: false };
   const args = Search.buildRgGrepArgs({ pattern: 'NEEDLE_A2', output_mode: 'content', context: 0, limit: 50, case_sensitive: true }, baseCtx(dir, { scope }), '.');
   assert.ok(args.some(a => a.includes('!/..secret')), 'rg args must include !/..secret exclusion');

   const res = await Search.grepFiles({ pattern: 'NEEDLE_A2' }, baseCtx(dir, { scope }));
   assert.equal(res.shown, 1);
   assert.match(res.text, /normal\/b\.js/);
   assert.doesNotMatch(res.text, /\.\.secret/);

   const gl = await Search.globFiles({ pattern: '**/*.js', hidden: true }, baseCtx(dir, { scope }));
   assert.equal(gl.shown, 1);
   assert.match(gl.text, /normal\/b\.js/);
   assert.doesNotMatch(gl.text, /\.\.secret/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
 });

 await checkRg('A4 & A7: byte cap aligns shown/hasMore and never fakes total when partial', async () => {
  const files = {};
  for (let i = 0; i < 80; i++) files[`dir/file_${String(i).padStart(3, '0')}_with_long_name_for_budget.js`] = `hit ${i}\n`;
  const dir = makeTempTree(files);
  try {
   const gl = await Search.globFiles({ pattern: '**/*.js', limit: 500 }, baseCtx(dir, { maxOutputBytes: 1500 }));
   assert.equal(gl.status, 'partial');
   assert.equal(gl.hasMore, true);
   assert.equal(gl.truncated, true);
   assert.equal(gl.total, null);
   assert.ok(gl.shown > 0 && gl.shown < 80);
   assert.match(gl.text, new RegExp(`Showing first ${gl.shown}`));
   assert.ok(Buffer.byteLength(gl.text, 'utf8') <= 1500);

   const gr = await Search.grepFiles({ pattern: 'hit', limit: 10 }, baseCtx(dir));
   assert.equal(gr.status, 'partial');
   assert.equal(gr.shown, 10);
   assert.equal(gr.hasMore, true);
   assert.equal(gr.total, null);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
 });

 await check('pre-aborted signal returns cancelled without spawning rg', async () => {
  const dir = makeTempTree({ 'a.js': 'hello\n' });
  try {
   const ac = new AbortController();
   ac.abort();
   const gr = await Search.grepFiles({ pattern: 'hello' }, baseCtx(dir, { signal: ac.signal, rgPath: 'nonexistent-rg' }));
   assert.equal(gr.status, 'cancelled');
   assert.equal(gr.cancelled, true);
   assert.equal(gr.shown, 0);
   assert.equal(gr.empty, false);
   assert.equal(gr.total, null);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
 });

 await check('missing rg returns clean unavailable error', async () => {
  const dir = makeTempTree({ 'a.js': 'hello\n' });
  try {
   const gr = await Search.grepFiles({ pattern: 'hello' }, baseCtx(dir, { rgPath: null }));
   assert.equal(gr.status, 'error');
   assert.equal(gr.reason, 'unavailable');
   assert.ok(gr.error);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
 });

 await check('A1: desktop/rules.js surfaces trustError when trusted.json is corrupted', () => {
  const fakeHome = fs.mkdtempSync(path.join(os.tmpdir(), 'og-home-'));
  const projDir = makeTempTree({ '.openghost/rules.json': JSON.stringify({ rules: [{ event: 'PreToolUse', then: [{ type: 'deny' }] }] }) });
  const origHome = os.homedir;
  try {
   fs.mkdirSync(path.join(fakeHome, 'OpenGhost'), { recursive: true });
   fs.writeFileSync(path.join(fakeHome, 'OpenGhost', 'trusted.json'), '{broken json');
   os.homedir = () => fakeHome;
   const info = RulesMain.project(projDir);
   assert.equal(info.trusted, false);
   assert.ok(info.trustError, 'corrupted trusted.json must report trustError');
  } finally {
   os.homedir = origHome;
   fs.rmSync(fakeHome, { recursive: true, force: true });
   fs.rmSync(projDir, { recursive: true, force: true });
  }
 });

 await check('A3: agent-tools.js marks cancelled-with-0-results as notDone=true, worked=false', async () => {
  let mockResult = null;
  const sandbox = { window: {}, console, Set, Map, RegExp, Date, JSON, Math, Number, String, Boolean, Array, Object, Error, Promise };
  sandbox.window = sandbox;
  sandbox.I18n = { t: k => k };
  sandbox.openghost = { tools: { run: async () => mockResult } };
  loadRendererScript('agent-tools.js', sandbox);
  const schemas = typeof sandbox.AgentTools.schemas === 'function' ? sandbox.AgentTools.schemas({}) : sandbox.AgentTools.schemas;
  const grepSchema = schemas.find(s => s.function.name === 'grep');
  const globSchema = schemas.find(s => s.function.name === 'glob');
  assert.ok(grepSchema && !grepSchema.function.parameters.properties.offset, 'grep schema must not expose offset');
  assert.ok(globSchema && !globSchema.function.parameters.properties.offset, 'glob schema must not expose offset');

  const outCancel = {};
  mockResult = { text: '(Search cancelled.)', status: 'cancelled', cancelled: true, shown: 0 };
  await sandbox.AgentTools.run('grep', { pattern: 'x' }, { id: 't1', cwd: root, outcome: outCancel });
  assert.equal(outCancel.notDone, true);
  assert.equal(outCancel.meta.worked, false);

  const outEmpty = {};
  mockResult = { text: '(no matches)', status: 'ok', cancelled: false, shown: 0, empty: true };
  await sandbox.AgentTools.run('grep', { pattern: 'x' }, { id: 't2', cwd: root, outcome: outEmpty });
  assert.equal(outEmpty.notDone, false);
  assert.equal(outEmpty.meta.worked, true);
 });

 await checkRg('F1: positive pattern/include never overrides .gitignore, hidden, or --type', async () => {
  const dir = makeTempTree({
   '.git/HEAD': 'ref: refs/heads/main\n',
   '.gitignore': 'ignored.txt\n',
   'visible.js': 'TOKEN_F1\n',
   'ignored.txt': 'TOKEN_F1\n',
   '.hidden.txt': 'TOKEN_F1\n',
  });
  try {
   const gDefault = await Search.globFiles({ pattern: '*' }, baseCtx(dir));
   assert.equal(gDefault.shown, 1);
   assert.match(gDefault.text, /visible\.js/);
   assert.doesNotMatch(gDefault.text, /ignored\.txt|\.hidden\.txt/);

   const gHidden = await Search.globFiles({ pattern: '*', hidden: true }, baseCtx(dir));
   assert.match(gHidden.text, /\.hidden\.txt/);
   assert.doesNotMatch(gHidden.text, /ignored\.txt/);

   const gNoIgnore = await Search.globFiles({ pattern: '*', no_ignore: true }, baseCtx(dir));
   assert.match(gNoIgnore.text, /ignored\.txt/);
   assert.doesNotMatch(gNoIgnore.text, /\.hidden\.txt/);

   const gBoth = await Search.globFiles({ pattern: '*', hidden: true, no_ignore: true }, baseCtx(dir));
   assert.match(gBoth.text, /visible\.js/);
   assert.match(gBoth.text, /ignored\.txt/);
   assert.match(gBoth.text, /\.hidden\.txt/);

   const grInclude = await Search.grepFiles({ pattern: 'TOKEN_F1', include: '*.txt' }, baseCtx(dir));
   assert.doesNotMatch(grInclude.text, /ignored\.txt/);

   const grIntersect = await Search.grepFiles({ pattern: 'TOKEN_F1', type: 'js', include: '*.txt' }, baseCtx(dir));
   assert.equal(grIntersect.shown, 0);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
 });

 await checkRg('F2, F3, F5, A2: 32 KiB cap on 1st match, invalid glob error, non-UTF-8 line, privateRoot exclude', async () => {
  const bigCJK = '漢'.repeat(1800);
  const dir = makeTempTree({
   'cjk.txt': `${bigCJK}\n${bigCJK}\n${bigCJK}\nNEEDLE_F2 ${bigCJK}\n${bigCJK}\n${bigCJK}\n${bigCJK}\n`,
   'cp1251.txt': Buffer.from([0x41, 0x53, 0x43, 0x49, 0x49, 0x20, 0xcf, 0xf0, 0xe8, 0xe2, 0xe5, 0xf2, 0x0a]),
  });
  try {
   const f2 = await Search.grepFiles({ pattern: 'NEEDLE_F2', context: 3 }, baseCtx(dir, { maxOutputBytes: 4096 }));
   assert.ok(Buffer.byteLength(f2.text, 'utf8') <= 4096, `expected <=4096 bytes, got ${Buffer.byteLength(f2.text, 'utf8')}`);
   assert.equal(f2.truncated, true);
   assert.equal(f2.status, 'partial');

   const f3 = await Search.globFiles({ pattern: '[unclosed' }, baseCtx(dir));
   assert.equal(f3.status, 'error');
   assert.equal(f3.reason, 'invalid_input');

   const f5 = await Search.grepFiles({ pattern: 'ASCII', path: 'cp1251.txt' }, baseCtx(dir, { targetFile: path.join(dir, 'cp1251.txt') }));
   assert.equal(f5.shown, 1);
   assert.match(f5.text, /\[non-UTF-8 line\]/);

   const priv = path.join(dir, 'AppDataPriv');
   const args = Search.buildRgGrepArgs({ pattern: 'x', output_mode: 'content', context: 0, limit: 10, case_sensitive: true }, baseCtx(dir, { scope: { privateRoot: priv } }), '.');
   assert.ok(args.some(a => a.includes('!/AppDataPriv')), 'rg args must exclude privateRoot');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
 });

 await check('final audit regressions: allowedHooks(snapshot), ps1->ps, unexpected exit code, single truncated match', async () => {
  const Plugins = require(path.join(root, 'desktop', 'plugins.js'));
  const fakeMgr = {
   snapshot: () => ({
    plugins: [
     { enabled: true, hooksState: 'allowed', hooks: { PreToolUse: [{ matcher: 'Grep', hooks: [{ type: 'deny' }] }] } },
     { enabled: false, hooksState: 'allowed', hooks: { PreToolUse: [{ matcher: 'Grep', hooks: [{ type: 'deny' }] }] } },
     { enabled: true, hooksState: 'pending', hooks: { PreToolUse: [{ matcher: 'Grep', hooks: [{ type: 'deny' }] }] } },
    ],
   }),
  };
  const got = Plugins.allowedHooks(fakeMgr);
  assert.equal(got.ok, true);
  assert.equal(got.hooks.length, 1);

  const errGot = Plugins.allowedHooks({ snapshot: () => { throw new Error('boom'); } });
  assert.equal(errGot.ok, false);

  const dir = makeTempTree({ 'script.ps1': 'Write-Host "PS1_HIT"\n', 'app.js': 'console.log("PS1_HIT");\n' });
  try {
   if (rg) {
    const psRes = await Search.grepFiles({ pattern: 'PS1_HIT', type: 'ps1' }, baseCtx(dir));
    assert.equal(psRes.status, 'ok');
    assert.equal(psRes.shown, 1);
    assert.match(psRes.text, /script\.ps1/);
    assert.doesNotMatch(psRes.text, /app\.js/);
   }

   // Unexpected non-0/1/2 exit code returns error, not status:ok
   const badExit = await Search.grepFiles({ pattern: 'x' }, baseCtx(dir, { rgPath: process.execPath }));
   assert.equal(badExit.status, 'error');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
 });

 await check('P1/P2 audit regressions: ancestor secret dir, ! in deny folder, explicit file type, glob single long path, brace glob, limit:null, renderer parity', async () => {
  // P1: ancestor path containing "secret" must NOT disable protected-file filtering inside targetDir
  const outer = fs.mkdtempSync(path.join(os.tmpdir(), 'og-anc-'));
  const secretProj = path.join(outer, 'secret', 'proj');
  fs.mkdirSync(secretProj, { recursive: true });
  fs.writeFileSync(path.join(secretProj, 'ok.txt'), 'TOKEN_P1\n');
  fs.writeFileSync(path.join(secretProj, '.env'), 'TOKEN_P1=topsecret\n');
  fs.writeFileSync(path.join(secretProj, 'cert.pem'), 'TOKEN_P1=pem\n');
  try {
   if (rg) {
    const gr = await Search.grepFiles({ pattern: 'TOKEN_P1' }, baseCtx(secretProj, { targetIsProtected: true }));
    assert.equal(gr.status, 'ok');
    assert.equal(gr.shown, 1);
    assert.match(gr.text, /ok\.txt/);
    assert.doesNotMatch(gr.text, /\.env|cert\.pem|topsecret/);

    const gl = await Search.globFiles({ pattern: '*', hidden: true, no_ignore: true }, baseCtx(secretProj, { targetIsProtected: true }));
    assert.equal(gl.shown, 1);
    assert.match(gl.text, /ok\.txt/);
    assert.doesNotMatch(gl.text, /\.env|cert\.pem/);
   }
  } finally { fs.rmSync(outer, { recursive: true, force: true }); }

  // P2: deny folder with "!" in name must not break rg glob parser
  if (rg) {
   const bangDir = makeTempTree({ 'x!y/a.js': 'BANG_HIT\n', 'ok/b.js': 'BANG_HIT\n' });
   try {
    const scope = { denyFolders: [path.join(bangDir, 'x!y')], denyFoldersReal: [path.join(bangDir, 'x!y')], denyAll: false, denyUnsupported: false };
    const gr = await Search.grepFiles({ pattern: 'BANG_HIT' }, baseCtx(bangDir, { scope }));
    assert.equal(gr.status, 'ok');
    assert.equal(gr.shown, 1);
    assert.match(gr.text, /ok\/b\.js/);
    const gl = await Search.globFiles({ pattern: '**/*.js' }, baseCtx(bangDir, { scope }));
    assert.equal(gl.status, 'ok');
    assert.equal(gl.shown, 1);
    assert.match(gl.text, /ok\/b\.js/);
   } finally { fs.rmSync(bangDir, { recursive: true, force: true }); }

   // P2: explicit file respects --type (app.js with type=py -> 0 matches)
   const typeDir = makeTempTree({ 'src/app.js': 'status:ok\n', 'src/other.py': 'status:ok\n' });
   try {
    const res = await Search.grepFiles({ pattern: 'status:ok', type: 'py' }, baseCtx(path.join(typeDir, 'src'), { cwd: typeDir, targetFile: path.join(typeDir, 'src', 'app.js') }));
    assert.equal(res.status, 'ok');
    assert.equal(res.shown, 0);
   } finally { fs.rmSync(typeDir, { recursive: true, force: true }); }

   // P3: single long path in glob must not claim hasMore=true
   const longRel = Array.from({ length: 6 }, (_, i) => `d${i}_${'x'.repeat(150)}`).join('/') + '.js';
   const longDir = makeTempTree({ [longRel]: 'x\n' });
   try {
    const gl = await Search.globFiles({ pattern: '**/*.js' }, baseCtx(longDir, { maxOutputBytes: 1024 }));
    assert.equal(gl.shown, 1);
    assert.equal(gl.truncated, true);
    assert.equal(gl.hasMore, false);
    assert.doesNotMatch(gl.text, /more files exist/i);
   } finally { fs.rmSync(longDir, { recursive: true, force: true }); }

   // P3: brace glob with wildcards + limit:null uses default limit
   const braceDir = makeTempTree({ 'agent-line.js': 'hit1\nhit2\n', 'other.txt': 'hit3\n' });
   try {
    const gl = await Search.globFiles({ pattern: '{agent-*.js,*.zzz}', limit: null }, baseCtx(braceDir));
    assert.equal(gl.shown, 1);
    assert.match(gl.text, /agent-line\.js/);
    const gr = await Search.grepFiles({ pattern: 'hit', limit: null }, baseCtx(braceDir));
    assert.equal(gr.shown, 3);
   } finally { fs.rmSync(braceDir, { recursive: true, force: true }); }
  }

  // P3: renderer parity (empty path treated as ".", outside path asks in ask mode, timeout-0 notDone=true, empty=false)
  const sandbox = { window: {}, console, Set, Map, RegExp, Date, JSON, Math, Number, String, Boolean, Array, Object, Error, Promise };
  sandbox.window = sandbox;
  sandbox.I18n = { t: k => k };
  sandbox.openghost = { tools: { run: async () => ({ status: 'partial', reason: 'timeout', timedOut: true, shown: 0, text: '(Search timed out)' }) } };
  loadRendererScript('agent-tools.js', sandbox);
  const cwd = path.resolve(root);
  assert.equal(Search.isProtectedPath('.npmrc.bak'), true);
  assert.equal(sandbox.AgentTools.needsApproval('grep', { path: '', pattern: 'x' }, { mode: 'ask', cwd }), false);
  assert.equal(sandbox.AgentTools.needsApproval('grep', { path: path.dirname(cwd), pattern: 'x' }, { mode: 'ask', cwd }), true);
  const outcome = {};
  await sandbox.AgentTools.run('grep', { pattern: 'x' }, { cwd, outcome });
  assert.equal(outcome.notDone, true);
  assert.equal(outcome.meta.empty, false);
 });

 await check('midday audit regressions (A/B/C/I/J): compound tool+path deny, single-file type operands, rg-unavailable hiding, segment insideFold, PlanProof empty:false', async () => {
  // A: compound tool + path deny rules via real desktop/tools.js::extractDenyPolicy
  const Module = require('node:module');
  const origLoad = Module._load;
  const fakeApp = { getPath: () => os.tmpdir() };
  let Tools;
  try {
   Module._load = function (req, parent, isMain) {
    if (req === 'electron') return { app: fakeApp, net: {} };
    return origLoad.apply(this, arguments);
   };
   Tools = require(path.join(root, 'desktop', 'tools.js'));
  } finally { Module._load = origLoad; }
  const proj = path.resolve(root);
  const compoundRules = [
   { on: true, event: 'PreToolUse', if: [{ field: 'tool', op: 'is', value: 'grep' }, { field: 'path', op: 'inFolder', value: 'secret' }], then: [{ type: 'deny' }] },
   { on: true, event: 'PreToolUse', if: [{ field: 'command', op: 'startsWith', value: 'rm' }], then: [{ type: 'deny' }] },
  ];
  const polGrep = Tools.extractDenyPolicy(compoundRules, proj, 'grep');
  assert.equal(polGrep.unsupported, false);
  assert.equal(polGrep.folders.length, 1);
  assert.ok(polGrep.folders[0].toLowerCase().endsWith('secret'));
  const polGlob = Tools.extractDenyPolicy(compoundRules, proj, 'glob');
  assert.equal(polGlob.unsupported, false);
  assert.equal(polGlob.folders.length, 0);

  const toolOnlyDeny = [{ on: true, event: 'PreToolUse', if: [{ field: 'tool', op: 'is', value: 'grep' }], then: [{ type: 'deny' }] }];
  assert.equal(Tools.extractDenyPolicy(toolOnlyDeny, proj, 'grep').all, true);
  assert.equal(Tools.extractDenyPolicy(toolOnlyDeny, proj, 'glob').all, false);

  const unknownField = [{ on: true, event: 'PreToolUse', if: [{ field: 'custom_x', op: 'is', value: '1' }], then: [{ type: 'deny' }] }];
  assert.equal(Tools.extractDenyPolicy(unknownField, proj, 'grep').unsupported, true);

  // B: single-file + type never passes "." or "--max-depth" to rg, and checks type before reading
  const typeDir = makeTempTree({ 'src/app.js': 'MATCH_B\n', 'src/sibling.js': 'MATCH_B\n', 'src/other.py': 'MATCH_B\n' });
  try {
   const appFile = path.join(typeDir, 'src', 'app.js');
   const argv = Search.buildRgGrepArgs(
    { pattern: 'MATCH_B', type: 'js', output_mode: 'content', context: 0, limit: 10, case_sensitive: true },
    baseCtx(path.join(typeDir, 'src'), { cwd: typeDir, targetFile: appFile }),
    'app.js'
   );
   assert.equal(argv[argv.length - 1], 'app.js');
   assert.ok(!argv.includes('--max-depth'), 'single-file search must never use --max-depth over directory');

   if (rg) {
    const matchJs = await Search.grepFiles({ pattern: 'MATCH_B', type: 'js' }, baseCtx(path.join(typeDir, 'src'), { cwd: typeDir, targetFile: appFile }));
    assert.equal(matchJs.status, 'ok');
    assert.equal(matchJs.shown, 1);
    assert.match(matchJs.text, /app\.js/);
    assert.doesNotMatch(matchJs.text, /sibling\.js/);

    const badType = await Search.grepFiles({ pattern: 'MATCH_B', type: 'nonexistenttype99' }, baseCtx(path.join(typeDir, 'src'), { cwd: typeDir, targetFile: appFile }));
    assert.equal(badType.status, 'error');
    assert.equal(badType.reason, 'invalid_input');
   }
  } finally { fs.rmSync(typeDir, { recursive: true, force: true }); }

  // C: hide grep/glob schemas and prompt lines when ripgrep is unavailable
  const sbNoRg = { window: {}, console, Set, Map, RegExp, Date, JSON, Math, Number, String, Boolean, Array, Object, Error, Promise };
  sbNoRg.window = sbNoRg;
  sbNoRg.I18n = { t: k => k };
  sbNoRg.openghost = { tools: { environment: async () => ({ os: 'Windows', shell: 'pwsh', git: '2.40', ripgrep: false }) } };
  loadRendererScript('agent-tools.js', sbNoRg);
  loadRendererScript('agent-prompt.js', sbNoRg);
  const envOff = await sbNoRg.AgentTools.environment();
  assert.equal(envOff.ripgrep, false);
  const namesOff = sbNoRg.AgentTools.schemas.map(s => s.function.name);
  assert.ok(!namesOff.includes('grep') && !namesOff.includes('glob'), 'grep/glob must be hidden when ripgrep=false');
  const promptOff = sbNoRg.AgentPrompt.build({ env: envOff });
  assert.doesNotMatch(promptOff, /\bgrep searches file contents\b/);
  const promptOn = sbNoRg.AgentPrompt.build({ env: { ...envOff, ripgrep: true } });
  assert.match(promptOn, /\bgrep searches file contents\b/);

  // I: insideFold uses segment comparison, not prefix "..foo"
  const denyRoot = path.join(os.tmpdir(), 'og-seg', 'a');
  const scopeI = { denyFolders: [denyRoot], denyFoldersReal: [denyRoot] };
  assert.equal(Search.withinScope(path.join(denyRoot, 'x.js'), scopeI, {}), false);
  assert.equal(Search.withinScope(path.join(os.tmpdir(), 'og-seg', '..a', 'x.js'), scopeI, {}), true);
  assert.equal(Search.withinScope(path.join(os.tmpdir(), 'og-seg', 'ab', 'x.js'), scopeI, {}), true);

  // J: PlanProof preserves explicit empty=false on timeout with 0 results
  const sbProof = { window: {}, console, Set, Map, RegExp, Date, JSON, Math, Number, String, Boolean, Array, Object, Error, Promise };
  sbProof.window = sbProof;
  loadRendererScript('plan-proof.js', sbProof);
  const ev = sbProof.PlanProof.read('grep', { pattern: 'x', path: '.' }, '(Search timed out)', {
   worked: false,
   meta: { kind: 'search', scope: 'local', shown: 0, empty: false, cancelled: false, timedOut: true, incomplete: true, partial: true, reason: 'timeout', worked: false },
  });
  assert.ok(ev && ev.kind === 'searched');
  assert.equal(ev.empty, false);
  assert.equal(ev.timedOut, true);
 });

 await check('final audit regressions: Windows NTFS ADS protected-path bypass, long-line match window & CJK budget, denyUnsupported parity, cancel before start', async () => {
  // 1. Windows NTFS ADS and trailing dots/spaces must be treated as protected in Search, AgentTools, and main Tools
  for (const p of [
   '.env::$DATA', 'sub/.env::$DATA', 'C:\\proj\\.env::$DATA', '.env.local::$DATA',
   'cert.pem::$DATA', 'cert.pem .::$DATA', 'id_rsa:stream', 'credentials.json::$DATA',
   '.git::$INDEX_ALLOCATION/config', '.env.', 'secret.yaml::$DATA',
  ]) {
   assert.equal(Search.isProtectedPath(p), true, `expected protected: ${p}`);
  }
  for (const p of ['.gitignore', '.github/workflows/ci.yml', '.dockerignore', '.envrc', 'secret-helper.js', 'src/app.js']) {
   assert.equal(Search.isProtectedPath(p), false, `expected allowed: ${p}`);
  }

  const adsDir = makeTempTree({ '.env': 'TOP_SECRET_VALUE=xyz\n', 'cert.pem': 'PRIVATE_KEY_DATA\n', 'ok.txt': 'hello\n' });
  try {
   // Renderer AgentTools.decision must ask with reason 'protected' for grep, glob, and read_file
   const sbAds = { window: {}, console, Set, Map, RegExp, Date, JSON, Math, Number, String, Boolean, Array, Object, Error, Promise };
   sbAds.window = sbAds;
   const Module = require('node:module');
   const origLoad = Module._load;
   const fakeApp = { getPath: () => os.tmpdir() };
   let Tools;
   try {
    Module._load = function (req, parent, isMain) {
     if (req === 'electron') return { app: fakeApp, net: {} };
     return origLoad.apply(this, arguments);
    };
    Tools = require(path.join(root, 'desktop', 'tools.js'));
   } finally { Module._load = origLoad; }

   for (const target of ['.env::$DATA', 'cert.pem::$DATA', 'id_rsa:stream', '.git::$INDEX_ALLOCATION']) {
    assert.equal(Tools.isProtectedPath(target), true, `${target} must be marked protected`);
   }

   // Cancel immediately after invoking runTool (before workingFolder resolves) must cancel cleanly
   const cancelPromise = Tools.runTool('cancel-race-1', 'grep', { pattern: 'hello' }, adsDir, null);
   Tools.cancel('cancel-race-1');
   const cancelRes = await cancelPromise;
   assert.equal(cancelRes.cancelled, true);
   assert.equal(cancelRes.status, 'cancelled');
  } finally { fs.rmSync(adsDir, { recursive: true, force: true }); }

  // 2. Long line match window: ASCII + CJK + tight maxOutputBytes with -C 3 context
  const longAscii = `${'x'.repeat(5000)}NEEDLE_TAIL${'y'.repeat(5000)}\n`;
  const longCjk = [
   `${'漢'.repeat(900)}`,
   `${'字'.repeat(900)}`,
   `${'文'.repeat(900)}`,
   `${'前'.repeat(2500)}目標_NEEDLE${'後'.repeat(2500)}`,
   `${'終'.repeat(900)}`,
  ].join('\n') + '\n';
  const longDir = makeTempTree({ 'ascii.txt': longAscii, 'cjk.txt': longCjk });
  try {
   if (rg) {
    const rAscii = await Search.grepFiles({ pattern: 'NEEDLE_TAIL', path: 'ascii.txt' }, baseCtx(longDir, { targetFile: path.join(longDir, 'ascii.txt') }));
    assert.equal(rAscii.status, 'ok');
    assert.equal(rAscii.shown, 1);
    assert.match(rAscii.text, /NEEDLE_TAIL/);

    const rCjk = await Search.grepFiles({ pattern: '目標_NEEDLE', context: 3 }, baseCtx(longDir, { maxOutputBytes: 4096 }));
    assert.equal(rCjk.shown, 1);
    assert.match(rCjk.text, /Line 4:/);
    assert.match(rCjk.text, /目標_NEEDLE/);
    assert.ok(!rCjk.text.includes('\uFFFD'), 'clipped Unicode line must not contain replacement characters');
    assert.ok(Buffer.byteLength(rCjk.text, 'utf8') <= 4096 + 64, 'tight output must stay within budget');
   }

   // 3. denyUnsupported message parity even on single-file target
   const rDeny = await Search.grepFiles({ pattern: 'NEEDLE_TAIL' }, baseCtx(longDir, { targetFile: path.join(longDir, 'ascii.txt'), scope: { denyUnsupported: true } }));
   assert.match(String(rDeny.error || ''), /project rules or trust settings/i);
   assert.doesNotMatch(String(rDeny.error || ''), /Search one file instead/i);
  } finally { fs.rmSync(longDir, { recursive: true, force: true }); }
 });

 await checkRg('ordinary grep crosses 5 MiB while multiline retains the documented boundary', async () => {
  const limit = Search.DEFAULTS.maxFileBytes;
  const dir = makeTempTree({
   'small.txt': 'COMMON_MARK SMALL_MARK\n',
   'minus.txt': sizedBuffer(limit - 1, 'COMMON_MARK MINUS_MARK'),
   'exact.txt': sizedBuffer(limit, 'COMMON_MARK EXACT_MARK'),
   'plus.txt': sizedBuffer(limit + 1, 'COMMON_MARK PLUS_MARK'),
  });
  try {
   assert.equal(fs.statSync(path.join(dir, 'minus.txt')).size, limit - 1);
   assert.equal(fs.statSync(path.join(dir, 'exact.txt')).size, limit);
   assert.equal(fs.statSync(path.join(dir, 'plus.txt')).size, limit + 1);
   const argv = Search.buildRgGrepArgs({ pattern: 'x', output_mode: 'content', context: 0, limit: 10, case_sensitive: true }, baseCtx(dir), '.');
   assert.ok(!argv.includes('--max-filesize'));
   const scopeNote = '(Search scope: files up to 5 MiB. Larger files are excluded.)';
   for (const output_mode of ['content', 'files', 'count']) {
    const hit = await Search.grepFiles({ pattern: 'PLUS_MARK', output_mode }, baseCtx(dir));
    assert.equal(hit.status, 'ok');
    assert.equal(hit.total, 1);
    assert.match(hit.text, /plus\.txt/);
    const empty = await Search.grepFiles({ pattern: 'PLUS_MARK', output_mode, multiline: true }, baseCtx(dir));
    assert.equal(empty.text, `(no matches)\n${scopeNote}`);
    assert.equal(empty.status, 'ok');
    assert.equal(empty.shown, 0);
    assert.equal(empty.empty, true);
    assert.equal(empty.total, 0);
    assert.equal(empty.hasMore, false);
    assert.equal(empty.truncated, false);
    assert.equal(empty.cancelled, false);
    assert.equal(empty.timedOut, false);
    assert.equal(empty.incomplete, false);
   }
   for (const [pattern, file] of [['MINUS_MARK', 'minus.txt'], ['EXACT_MARK', 'exact.txt'], ['SMALL_MARK', 'small.txt']]) {
    const hit = await Search.grepFiles({ pattern }, baseCtx(dir));
    assert.equal(hit.status, 'ok');
    assert.equal(hit.shown, 1);
    assert.match(hit.text, new RegExp(file.replace('.', '\\.')));
   }
   const mixed = await Search.grepFiles({ pattern: 'COMMON_MARK' }, baseCtx(dir));
   assert.equal(mixed.status, 'ok');
   assert.equal(mixed.shown, 4);
   assert.equal(mixed.hasMore, false);
   assert.equal(mixed.total, 4);
   assert.match(mixed.text, /plus\.txt/);
   assert.equal((await Search.grepFiles({ pattern: 'MISSING' }, baseCtx(dir))).text, '(no matches)');

   const exactFile = path.join(dir, 'exact.txt');
   const explicitEmpty = await Search.grepFiles({ pattern: 'NO_SUCH_MARK' }, baseCtx(dir, { cwd: dir, targetFile: exactFile }));
   assert.equal(explicitEmpty.text, '(no matches)');
   assert.equal(explicitEmpty.status, 'ok');
   assert.equal(explicitEmpty.shown, 0);
   assert.equal(explicitEmpty.empty, true);
   assert.equal(explicitEmpty.total, 0);
   const explicitExact = await Search.grepFiles({ pattern: 'EXACT_MARK' }, baseCtx(dir, { cwd: dir, targetFile: exactFile }));
   assert.equal(explicitExact.status, 'ok');
   assert.equal(explicitExact.shown, 1);
   assert.match(explicitExact.text, /EXACT_MARK/);

   let spawned = 0;
   const engine = searchModule(process.platform, (...args) => { spawned += 1; return childProcess.spawn(...args); });
   const again = await engine.grepFiles({ pattern: 'PLUS_MARK' }, baseCtx(dir, { rgPath: rg }));
   assert.match(again.text, /PLUS_MARK/);
   assert.equal(spawned, 1, 'folder grep must not perform a second pass');

   const Module = require('node:module');
   const origLoad = Module._load;
   let Tools;
   try {
    Module._load = function (req, ...args) {
     if (req === 'electron') return { app: { getPath: () => os.tmpdir() }, net: {} };
     return origLoad.apply(this, [req, ...args]);
    };
    Tools = require(path.join(root, 'desktop', 'tools.js'));
   } finally { Module._load = origLoad; }
   const explicitLarge = await Tools.runTool('explicit-large-1', 'grep', { pattern: 'PLUS_MARK', path: 'plus.txt' }, dir, null);
   assert.equal(explicitLarge.total, 1);
   assert.match(explicitLarge.text, /PLUS_MARK/);
   const multi = await Tools.runTool('explicit-large-2', 'grep', { pattern: 'PLUS_MARK', path: 'plus.txt', multiline: true }, dir, null);
   assert.match(multi.error, /5 MiB multiline/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
 });

 await check('grep bounds raw records before parsing, including split UTF-8, totals and close tails', async () => {
  const record = JSON.stringify({ type: 'match', data: { path: { text: 'a.txt' }, lines: { text: '界' }, line_number: 1 } });
  const bytes = Buffer.byteLength(record);
  for (const [chunks, maxRecordBytes, maxRawBytes, shown] of [
   [[record + '\n'], bytes - 1, 1000, 0],
   [[record.slice(0, 20), record.slice(20)], bytes - 1, 1000, 0],
   [[record + '\r\n' + record + '\n'], bytes + 1, bytes * 2 + 2, 1],
   [[record + '\n', record], bytes, bytes * 2, 1],
  ]) {
   let kills = 0;
   const engine = searchModule(process.platform, () => {
    const child = new EventEmitter();
    child.stdout = new EventEmitter();
    child.stderr = new EventEmitter();
    child.stdout.setEncoding = child.stderr.setEncoding = () => {};
    child.kill = () => { kills++; };
    setImmediate(() => {
     for (const c of chunks) child.stdout.emit('data', c);
     child.emit('close', 0);
    });
    return child;
   });
   const r = await engine.grepFiles({ pattern: '界' }, baseCtx(root, { rgPath: mockRg, maxRecordBytes, maxRawBytes }));
   assert.equal(r.status, 'partial');
   assert.equal(r.reason, 'output_budget');
   assert.equal(r.shown, shown);
   assert.equal(r.incomplete, true);
   assert.equal(r.hasMore, false);
   assert.equal(r.empty, false);
   assert.equal(r.total, null);
   assert.equal(kills, 1);
   assert.match(r.text, /files mode/);
   assert.doesNotMatch(r.text, /unreadable|no matches/);
   if (shown) assert.match(r.text, /界/);
  }
 });

 await checkRg('B: glob 1600 matches resolves only the sorted prefix candidates', async () => {
  const files = {};
  for (let i = 0; i < 1600; i++) files[`packages/p${i % 40}/src/unit${i}.ts`] = 'x';
  const dir = makeTempTree(files);
  try {
   const target = path.join(dir, 'packages');
   const realTarget = path.resolve(fs.realpathSync(target));
   const calls = { root: 0, files: 0 };
   const physical = file => {
    const real = fs.realpathSync(file);
    if (path.resolve(real) === realTarget) calls.root += 1;
    else calls.files += 1;
    return real;
   };
   const res = await Search.globFiles({ pattern: '**/*.ts', limit: 100 }, baseCtx(dir, { cwd: dir, targetDir: target, scope: {}, physical }));
   const expected = Object.keys(files).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
   assert.deepEqual(globPaths(res), expected.slice(0, 100));
   assert.equal(res.shown, 100);
   assert.equal(res.hasMore, true);
   assert.equal(res.status, 'partial');
   assert.equal(res.total, null);
   assert.ok(calls.files <= 101, `expected <=101 file physical checks, got ${calls.files}`);
   assert.ok(calls.root >= 1 && calls.root <= 2, `unexpected root physical checks: ${calls.root}`);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
 });

 await check('B: bounded glob queue matches previous algorithm across limits, denials and physical errors', async () => {
  const dir = makeTempTree({ 'placeholder.js': 'x' });
  try {
   const denied = file => file.startsWith('node_modules/') || file.startsWith('.env');
   const streams = {
    zero: [],
    exactlyLimit: ['c.js', 'a.js', 'b.js'],
    limitPlusOne: ['d.js', 'b.js', 'a.js', 'c.js'],
    exactlyScanCap: ['f.js', 'e.js', 'd.js', 'c.js', 'b.js', 'a.js'],
    overflowWithDenials: ['node_modules/0.js', '.env.js', 'd.js', 'c.js', 'node_modules/y.js', 'e.js', 'a.js', 'f.js', 'b.js', 'g.js', 'h.js'],
   };
   for (const [name, items] of Object.entries(streams)) {
    const engine = streamEngine(items);
    const ctx = baseCtx(dir, { cwd: dir, targetDir: dir, scope: {}, globScanCap: 6, physical: file => file });
    const res = await engine.globFiles({ pattern: '*.js', limit: 3 }, ctx);
    const legacy = legacyGlobResult(items, 3, 6, file => !denied(file));
    assert.deepEqual(globPaths(res), legacy.shown, name);
    assert.equal(res.shown, legacy.shown.length, name);
    assert.equal(res.hasMore, legacy.hasMore, name);
    assert.equal(res.total, legacy.hasMore ? null : legacy.shown.length, name);
    if (legacy.capped) assert.match(res.text, /Scan capped at 6 files/, name);
    else assert.doesNotMatch(res.text, /Scan capped/, name);
    if (!items.length) {
     assert.equal(res.text, '(no files found)');
     assert.equal(res.empty, true);
     assert.equal(res.status, 'ok');
    }
   }
   const boomEngine = streamEngine(['boom.js', 'ok.js']);
   const boom = await boomEngine.globFiles({ pattern: '*.js' }, baseCtx(dir, { cwd: dir, targetDir: dir, scope: {}, physical: file => {
    if (String(file).endsWith('boom.js')) throw new Error('unresolved');
    return file;
   } }));
   assert.deepEqual(globPaths(boom), ['ok.js']);
   assert.equal(boom.status, 'ok');
   assert.equal(boom.total, 1);
   assert.doesNotMatch(boom.text, /boom\.js/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
 });

 await check('glob overlaps sparse matches with traversal without exhausting the validation budget', async () => {
  const items = ['z.js', 'y.js', 'x.js', ...Array(96).fill('skip.txt'), 'a.js', 'b.js', 'c.js'];
  const checked = [];
  let early;
  const engine = streamEngine(items, { stall(child) {
   early = checked.slice();
   child.emit('close', 0);
  } });
  const res = await engine.globFiles({ pattern: '*.js', limit: 2 }, baseCtx(root, {
   rgPath: mockRg, scope: {}, physical(file) {
    if (file.endsWith('.js')) checked.push(path.basename(file));
    if (file.endsWith('z.js')) throw new Error('unresolved');
    return file;
   },
  }));
  assert.deepEqual(early, ['z.js', 'y.js']);
  assert.deepEqual(globPaths(res), ['a.js', 'b.js']);
  assert.equal(res.hasMore, true);
  assert.equal(checked.length, 5);
  const many = Array.from({ length: 1600 }, (_, i) => 'm' + i + '.js');
  const wide = streamEngine([...many, ...Array(1600).fill('skip.txt')], { batch: true });
  let visits = 0;
  const result = await wide.globFiles({ pattern: '*.js' }, baseCtx(root, {
   rgPath: mockRg, scope: {}, physical(file) { if (file.endsWith('.js')) visits++; return file; },
  }));
  assert.equal(visits, 101);
  assert.deepEqual(globPaths(result), many.sort().slice(0, 100));
 });

 await check('glob keeps verified paths when rg stalls before close', async () => {
  const engine = streamEngine(['c.js', 'deny.js', 'b.js', 'a.js'], { stall: true });
  const checked = [];
  const result = await engine.globFiles({ pattern: '*.js' }, baseCtx(root, {
   rgPath: mockRg, timeoutMs: 300, scope: {}, physical(file) {
    if (file.endsWith('.js')) checked.push(path.basename(file));
    if (file.endsWith('deny.js')) throw new Error('unresolved');
    return file;
   },
  }));
  assert.equal(result.reason, 'timeout');
  assert.equal(result.total, null);
  assert.equal(result.empty, false);
  assert.deepEqual(checked, ['c.js', 'deny.js', 'b.js', 'a.js']);
  assert.deepEqual(globPaths(result), ['a.js', 'b.js', 'c.js']);
 });

 await check('glob merges a resumed stream with the verified prefix after a stall', async () => {
  let child;
  const items = [...Array.from({ length: 33 }, (_, i) => 'closed/' + i + '.js'), 'z.js', 'y.js', 'x.js'];
  const engine = streamEngine(items, { stall: stream => { child = stream; } });
  let checks = 0;
  const result = await engine.globFiles({ pattern: '*.js', limit: 2 }, baseCtx(root, {
   rgPath: mockRg, timeoutMs: 800, scope: { denyFolders: [path.join(root, 'closed')] }, physical(file) {
    if (file.endsWith('.js')) checks++;
    if (file.endsWith('x.js')) queueMicrotask(() => {
     child.stdout.emit('data', 'b.js\0a.js\0');
     child.emit('close', 0);
    });
    return file;
   },
  }));
  assert.equal(checks, 38);
  assert.equal(result.reason, 'limit');
  assert.equal(result.timedOut, false);
  assert.deepEqual(globPaths(result), ['a.js', 'b.js']);
 });

 await check('glob stops inside a single overflowing stdout chunk on timeout or abort', async () => {
  const items = Array.from({ length: 4010 }, (_, i) => 'f' + i + '.js');
  for (const abort of [false, true]) {
   const ac = new AbortController();
   let checks = 0;
   const engine = streamEngine(items, { batch: true });
   const result = await engine.globFiles({ pattern: '*.js' }, baseCtx(root, {
    rgPath: mockRg, timeoutMs: abort ? 30000 : 250, signal: ac.signal, scope: {}, physical(file) {
     if (file.endsWith('.js') && ++checks === 1) {
      if (abort) ac.abort();
      else Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 300);
     }
     return file;
    },
   }));
   assert.equal(checks, 1);
   assert.equal(result.reason, abort ? 'cancelled' : 'timeout');
   assert.deepEqual(globPaths(result), ['f0.js']);
   assert.equal(result.hasMore, false);
  }
 });

 await check('glob accounts for the combined scan and raw limit warnings in its byte budget', async () => {
  const items = ['a'.repeat(841) + '.js', 'zzz.js', 'yyy.js', 'xxx.js', 'ignored.txt'];
  const result = await streamEngine(items, {batch: true}).globFiles({pattern: '*.js', limit: 1},
   baseCtx(root, {rgPath: mockRg, scope: {}, physical: f => f, globScanCap: 3, maxOutputBytes: 1024,
    maxRawBytes: items.join('\0').length}));
  assert.equal(result.reason, 'output_budget');
  assert.match(result.text, /Scan capped at 3/);
  assert.match(result.text, /raw search output limit/);
  assert.ok(Buffer.byteLength(result.text) <= 1024);
 });

 await check('glob proves overflow without spending an extra slot when limit equals scan cap', async () => {
  for (const count of [3, 4, 10]) {
   const names = ['z.js','y.js','x.js','a.js','b.js','c.js','d.js','e.js','f.js','g.js'].slice(0, count);
   const res = await streamEngine(names).globFiles({ pattern: '*.js', limit: 3 },
    baseCtx(root, { globScanCap: 3, rgPath: mockRg, scope: {}, physical: f => f }));
   assert.deepEqual(globPaths(res), ['x.js','y.js','z.js']);
   assert.equal(res.text.includes('Scan capped at 3'), count > 3);
   assert.equal(res.hasMore, count > 3);
  }
 });

 await check('B: glob cancellation, timeout, code 2, truncation and cwd display stay honest', async () => {
  const dir = makeTempTree({ 'placeholder.js': 'x' });
  try {
   const ac0 = new AbortController();
   ac0.abort();
   const pre = await Search.globFiles({ pattern: '*' }, baseCtx(dir, { signal: ac0.signal, rgPath: 'nonexistent-rg' }));
   assert.equal(pre.text, '(Search cancelled.)');
   assert.equal(pre.status, 'cancelled');
   assert.equal(pre.cancelled, true);
   assert.equal(pre.empty, false);
   assert.equal(pre.total, null);

   const sub = path.join(dir, 'sub');
   const engineCwd = streamEngine(['x.js', 'dir/y.js']);
   const cwdRes = await engineCwd.globFiles({ pattern: '*.js' }, baseCtx(dir, { cwd: dir, targetDir: sub, scope: {}, physical: file => file }));
   assert.deepEqual(globPaths(cwdRes), ['sub/dir/y.js', 'sub/x.js']);
   assert.equal(cwdRes.status, 'ok');

   const many = Array.from({ length: 140 }, (_, i) => `d${String(i).padStart(3, '0')}/${'x'.repeat(40)}.js`);
   const trunc = await streamEngine(many).globFiles({ pattern: '**/*.js', limit: 500 }, baseCtx(dir, {
    cwd: dir, targetDir: dir, scope: {}, physical: file => file, maxOutputBytes: 1024,
   }));
   assert.equal(trunc.truncated, true);
   assert.equal(trunc.status, 'partial');
   assert.equal(trunc.hasMore, true);
   assert.ok(trunc.shown > 0 && trunc.shown < 140);
   assert.ok(Buffer.byteLength(trunc.text, 'utf8') <= 1024);
   assert.equal(trunc.total, null);

   const ac = new AbortController();
   let checks = 0;
   const cancelStream = Array.from({ length: 140 }, (_, i) => `f${String(i).padStart(3, '0')}.js`);
   const cancelRes = await streamEngine(cancelStream).globFiles({ pattern: '*.js' }, baseCtx(dir, {
    cwd: dir, targetDir: dir, scope: {}, signal: ac.signal,
    physical: file => {
     if (!String(file).endsWith('.js')) return file;
     checks += 1;
     if (checks === 40) ac.abort();
     return file;
    },
   }));
   assert.equal(cancelRes.status, 'cancelled');
   assert.equal(cancelRes.cancelled, true);
   assert.equal(cancelRes.shown, 40);
   assert.equal(checks, 40);
   assert.equal(cancelRes.total, null);
   assert.match(cancelRes.text, /f039\.js/);
   assert.doesNotMatch(cancelRes.text, /f040\.js/);

   let timedChecks = 0;
   const timeStream = Array.from({ length: 140 }, (_, i) => `t${String(i).padStart(3, '0')}.js`);
   const timeRes = await streamEngine(timeStream).globFiles({ pattern: '*.js' }, baseCtx(dir, {
    cwd: dir, targetDir: dir, scope: {}, timeoutMs: 500,
    physical: file => {
     if (!String(file).endsWith('.js')) return file;
     timedChecks += 1;
     if (timedChecks === 1) { const end = Date.now() + 600; while (Date.now() < end) {} }
     return file;
    },
   }));
   assert.equal(timeRes.status, 'partial');
   assert.equal(timeRes.timedOut, true);
   assert.equal(timeRes.cancelled, false);
   assert.equal(timeRes.shown, 1);
   assert.equal(timeRes.total, null);
   assert.match(timeRes.text, /Search timed out/);

   const partial = await streamEngine(['ok.js'], { code: 2, stderr: 'rg: warning' }).globFiles({ pattern: '*.js' },
    baseCtx(dir, { cwd: dir, targetDir: dir, scope: {}, physical: file => file }));
   assert.equal(partial.status, 'partial');
   assert.equal(partial.incomplete, true);
   assert.deepEqual(globPaths(partial), ['ok.js']);
   assert.match(partial.text, /Incomplete result/);

   const errorRes = await streamEngine(['node_modules/x.js'], { code: 2, stderr: 'rg: bad pattern\nsecond' }).globFiles({ pattern: '*.js' },
    baseCtx(dir, { cwd: dir, targetDir: dir, scope: {}, physical: file => file }));
   assert.equal(errorRes.status, 'error');
   assert.equal(errorRes.reason, 'invalid_input');
   assert.equal(errorRes.error, 'rg: bad pattern');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
 });

 await check('C: prompt and grep schema teach scope and tool choice without leaking hints when rg is absent', async () => {
  const make = async ripgrep => {
   const sandbox = { window: {}, console, Set, Map, RegExp, Date, JSON, Math, Number, String, Boolean, Array, Object, Error, Promise };
   sandbox.window = sandbox;
   sandbox.I18n = { t: k => k };
   sandbox.openghost = { tools: { environment: async () => ({ os: 'Windows', shell: 'pwsh', git: '2.40', ripgrep }) } };
   loadRendererScript('agent-tools.js', sandbox);
   loadRendererScript('agent-prompt.js', sandbox);
   await sandbox.AgentTools.environment();
   return { schemas: sandbox.AgentTools.schemas, prompt: sandbox.AgentPrompt.build({ env: { shell: 'pwsh', ripgrep } }) };
  };
  const on = await make(true);
  const grep = on.schemas.find(s => s.function.name === 'grep');
  assert.ok(grep);
  assert.match(grep.function.description, /5 MiB/);
  assert.match(grep.function.description, /Skips heavy folders and secrets\./);
  assert.match(on.prompt, /grep searches file contents .*5 MiB per file only for multiline.*files mode.*context.*glob.*list_files.*read_file.*Narrow broad searches/);

  const off = await make(false);
  assert.ok(!off.schemas.some(s => s.function.name === 'grep' || s.function.name === 'glob'));
  assert.doesNotMatch(off.prompt, /grep searches file contents|Use glob for filename patterns|files mode to locate references|up to 5 MiB per file/);
 });

 await check('extractDenyPolicy handles regex/matches on absent fields and risky outside-workspace searches', () => {
  const Module = require('node:module');
  const origLoad = Module._load;
  let Tools;
  try {
   Module._load = function (req, ...args) {
    if (req === 'electron') return { app: { getPath: () => os.tmpdir() }, net: {} };
    return origLoad.apply(this, [req, ...args]);
   };
   Tools = require(path.join(root, 'desktop', 'tools.js'));
  } finally { Module._load = origLoad; }
  const proj = path.join(os.tmpdir(), 'og-policy-proj');
  const secret = path.join(os.tmpdir(), 'og-policy-secret');

  // Unrelated global deny rules with regex/matches on absent search fields must not break grep/glob.
  const pRegex = Tools.extractDenyPolicy([{ on: true, event: 'PreToolUse', if: [{ field: 'command', op: 'regex', value: 'rm -rf|git push' }], then: [{ type: 'deny' }] }], proj, 'grep');
  assert.deepEqual(pRegex, { folders: [], all: false, unsupported: false });
  const pMatches = Tools.extractDenyPolicy([{ on: true, event: 'PreToolUse', if: [{ field: 'site', op: 'matches', value: '*bank*' }], then: [{ type: 'deny' }] }], proj, 'glob');
  assert.deepEqual(pMatches, { folders: [], all: false, unsupported: false });
  // A wildcard that matches the empty string still denies, matching rules.js::holds.
  const pWild = Tools.extractDenyPolicy([{ on: true, event: 'PreToolUse', if: [{ field: 'command', op: 'matches', value: '*' }], then: [{ type: 'deny' }] }], proj, 'grep');
  assert.equal(pWild.all, true);
  // Tool condition with `matches` works too.
  const pTool = Tools.extractDenyPolicy([{ on: true, event: 'PreToolUse', if: [{ field: 'tool', op: 'matches', value: 'gr*' }, { field: 'path', op: 'inFolder', value: secret }], then: [{ type: 'deny' }] }], proj, 'grep');
  assert.equal(pTool.folders.length, 1);
  assert.equal(pTool.unsupported, false);

  // `risky: isOn` + `inFolder` is inapplicable inside workspace, but enforced for outside/protected searches.
  const riskyRule = [{ on: true, event: 'PreToolUse', if: [{ field: 'risky', op: 'isOn' }, { field: 'path', op: 'inFolder', value: secret }], then: [{ type: 'deny' }] }];
  assert.deepEqual(Tools.extractDenyPolicy(riskyRule, proj, 'grep', { risky: false }), { folders: [], all: false, unsupported: false });
  const pRisky = Tools.extractDenyPolicy(riskyRule, proj, 'grep', { risky: true });
  assert.equal(pRisky.folders.length, 1);
  assert.equal(pRisky.unsupported, false);
 });

 await check('PlanProof.read text fallback parses count mode, glob cap, raw budget, and empty glob accurately', () => {
  const sandbox = { window: {} };
  loadRendererScript('plan-proof.js', sandbox);
  const PP = sandbox.window.PlanProof;
  const countRes = PP.read('grep', JSON.stringify({ pattern: 'x', output_mode: 'count' }), 'Found matches in 2 files\n\na.js: 1\nb.js: 3', { worked: true });
  assert.equal(countRes.empty, false);
  assert.equal(countRes.incomplete, false);
  const countMore = PP.read('grep', JSON.stringify({ pattern: 'x', output_mode: 'count' }), 'Found matches in 2+ files\n\na.js: 1\n\n(Showing first 2; more matches exist. Narrow path, include, or pattern.)', { worked: true });
  assert.equal(countMore.empty, false);
  assert.equal(countMore.incomplete, true);
  const globCap = PP.read('glob', JSON.stringify({ pattern: '*' }), 'a.js\n\n(Scan capped at 2000 files; narrow path or pattern.)', { worked: true });
  assert.equal(globCap.empty, false);
  assert.equal(globCap.incomplete, true);
  const globEmpty = PP.read('glob', JSON.stringify({ pattern: '*.nope' }), '(no files found)', { worked: true });
  assert.equal(globEmpty.empty, true);
  const rawBudget = PP.read('grep', JSON.stringify({ pattern: 'x' }), 'Found 1 matches\n\na.js\n  Line 1: x\n\n(Incomplete result: raw search output limit reached. Try files mode or narrow the path.)', { worked: true });
  assert.equal(rawBudget.empty, false);
  assert.equal(rawBudget.incomplete, true);
 });

 await check('whitespace-only search path normalizes to workspace root consistently across renderer and main', async () => {
  const sandbox = { window: {}, console, Set, Map, RegExp, Date, JSON, Math, Number, String, Boolean, Array, Object, Error, Promise };
  sandbox.window = sandbox;
  sandbox.I18n = { t: k => k };
  sandbox.openghost = { tools: {} };
  loadRendererScript('agent-tools.js', sandbox);
  const dir = makeTempTree({ 'hello.txt': 'WHITESPACE_OK\n' });
  try {
   assert.equal(sandbox.AgentTools.needsApproval('grep', { pattern: 'WHITESPACE_OK', path: '   ' }, { cwd: dir, mode: 'ask' }), false);
   const Module = require('node:module');
   const origLoad = Module._load;
   let Tools;
   try {
    Module._load = function (req, ...args) {
     if (req === 'electron') return { app: { getPath: () => os.tmpdir() }, net: {} };
     return origLoad.apply(this, [req, ...args]);
    };
    Tools = require(path.join(root, 'desktop', 'tools.js'));
   } finally { Module._load = origLoad; }
   if (rg) {
    const res = await Tools.runTool('ws-1', 'grep', { pattern: 'WHITESPACE_OK', path: '   ' }, dir, null);
    assert.equal(res.status, 'ok');
    assert.equal(res.shown, 1);
   }
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
 });

 await checkRg('globToRegex preserves root anchors (/path, ./file), nested braces, and rejects stray braces', async () => {
  const dir = makeTempTree({
   'desktop/a.js': 'MARK_ROOT\n',
   'desktop/search.js': 'MARK_ROOT\n',
   'sub/desktop/b.js': 'MARK_ROOT\n',
   'tests/search.js': 'MARK_ROOT\n',
   'server/search.js': 'MARK_ROOT\n',
   'other/search.js': 'MARK_ROOT\n',
  });
  try {
   const rooted = await Search.globFiles({ pattern: '/desktop/*.js' }, baseCtx(dir));
   assert.deepEqual(rooted.text.split('\n').sort(), ['desktop/a.js', 'desktop/search.js']);
   const dotRel = await Search.globFiles({ pattern: './search.js' }, baseCtx(dir));
   assert.equal(dotRel.text, '(no files found)');
   const dotRelHit = await Search.globFiles({ pattern: './desktop/search.js' }, baseCtx(dir));
   assert.equal(dotRelHit.text, 'desktop/search.js');
   const nested = await Search.globFiles({ pattern: '{desktop,{tests,server}}/search.js' }, baseCtx(dir));
   assert.deepEqual(nested.text.split('\n').sort(), ['desktop/search.js', 'server/search.js', 'tests/search.js']);
   const grepInc = await Search.grepFiles({ pattern: 'MARK_ROOT', include: './search.js', output_mode: 'files' }, baseCtx(dir));
   assert.equal(grepInc.shown, 0);
   const badBrace = await Search.globFiles({ pattern: 'desktop/a}.js' }, baseCtx(dir));
   assert.equal(badBrace.reason, 'invalid_input');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
 });

 await checkRg('grep handles a file literally named "-" without hanging on stdin', async () => {
  const dir = makeTempTree({ '-': 'HYPHEN_FILE_OK\n' });
  try {
   const targetFile = path.join(dir, '-');
   const res = await Search.grepFiles({ pattern: 'HYPHEN_FILE_OK' }, baseCtx(dir, { cwd: dir, targetFile, timeoutMs: 2000 }));
   assert.equal(res.status, 'ok');
   assert.equal(res.shown, 1);
   assert.match(res.text, /HYPHEN_FILE_OK/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
 });

 await check('partial search with zero shown results sets worked=false while complete zero and partial-with-hits keep worked=true', async () => {
  const sandbox = { window: {}, console, Set, Map, RegExp, Date, JSON, Math, Number, String, Boolean, Array, Object, Error, Promise };
  sandbox.window = sandbox;
  sandbox.I18n = { t: k => k };
  let stubResult = null;
  sandbox.openghost = { tools: { run: async () => stubResult } };
  loadRendererScript('agent-tools.js', sandbox);
  const run = async result => {
   stubResult = result;
   const outcome = {};
   await sandbox.AgentTools.run('grep', { pattern: 'x' }, { id: 'p1', cwd: root, outcome });
   return outcome;
  };
  const partialZero = await run({ text: '(Incomplete result: raw search output limit reached.)', status: 'partial', reason: 'output_budget', shown: 0, incomplete: true, timedOut: false, cancelled: false });
  assert.equal(partialZero.notDone, false);
  assert.equal(partialZero.meta.worked, false);
  assert.equal(partialZero.meta.partial, true);
  const partialHits = await run({ text: 'Found 1+ matches\n\na.js\n  Line 1: x', status: 'partial', reason: 'limit', shown: 1, incomplete: false, timedOut: false, cancelled: false });
  assert.equal(partialHits.meta.worked, true);
  const completeZero = await run({ text: '(no matches)', status: 'ok', reason: '', shown: 0, empty: true, incomplete: false, timedOut: false, cancelled: false });
  assert.equal(completeZero.meta.worked, true);
 });

 await check('plugins.allowedHooks skips disabled plugins and plugins without allowed hooks without building snapshot', () => {
  const Plugins = require(path.join(root, 'desktop', 'plugins.js'));
  const inspected = [];
  let snapshotCalled = false;
  const fakeManager = {
   ensureLoaded() {},
   entries: [
    { id: 'disabled', enabled: false, hookChoice: { allowed: true } },
    { id: 'no-hooks', enabled: true, hookChoice: null },
    { id: 'active', enabled: true, hookChoice: { allowed: true } },
   ],
   inspectInstalled(entry) {
    inspected.push(entry.id);
    return { enabled: true, hooksState: 'allowed', hooks: { PreToolUse: [{ matcher: 'Grep', hooks: [] }] } };
   },
   snapshot() { snapshotCalled = true; return { plugins: [] }; },
  };
  const res = Plugins.allowedHooks(fakeManager);
  assert.equal(res.ok, true);
  assert.equal(res.hooks.length, 1);
  assert.deepEqual(inspected, ['active']);
  assert.equal(snapshotCalled, false);
 });

 await check('audit #1: explicit protected path/targetFile cannot bypass protection in Search, Tools, or AgentTools', async () => {
  const dir = makeTempTree({
   '.env': 'SECRET_VAL=topsecret\n',
   '.git/config': 'SECRET_VAL=gitconfig\n',
   '.ssh/id_rsa': 'SECRET_VAL=sshkey\n',
   'sub/cert.pem': 'SECRET_VAL=pemkey\n',
   'ok.js': 'SECRET_VAL=safe\n',
  });
  const Module = require('node:module');
  const origLoad = Module._load;
  let Tools;
  try {
   Module._load = function (req, ...args) {
    if (req === 'electron') return { app: { getPath: () => os.tmpdir() }, net: {} };
    return origLoad.apply(this, [req, ...args]);
   };
   Tools = require(path.join(root, 'desktop', 'tools.js'));
  } finally { Module._load = origLoad; }

  try {
   // Spy proves rg is never even spawned for protected targetFile or targetDir.
   let spawned = 0;
   const spyEngine = searchModule(process.platform, () => { spawned += 1; throw new Error('must not spawn'); });
   const rEnvFile = await spyEngine.grepFiles({ pattern: 'SECRET_VAL' }, baseCtx(dir, { cwd: dir, targetDir: dir, targetFile: path.join(dir, '.env'), rgPath: mockRg }));
   assert.equal(rEnvFile.reason, 'protected');
   const rGitDir = await spyEngine.grepFiles({ pattern: 'SECRET_VAL' }, baseCtx(dir, { cwd: dir, targetDir: path.join(dir, '.git'), rgPath: mockRg }));
   assert.equal(rGitDir.reason, 'protected');
   const rSshGlob = await spyEngine.globFiles({ pattern: '*' }, baseCtx(dir, { cwd: dir, targetDir: path.join(dir, '.ssh'), rgPath: mockRg }));
   assert.equal(rSshGlob.reason, 'protected');
   assert.equal(spawned, 0, 'rg must never be spawned for protected target paths');

   // Tools.runTool blocks explicit protected paths (files, dirs, ADS, and symlinks to protected targets).
   for (const badPath of ['.env', '.git', '.ssh', 'sub/cert.pem', '.env::$DATA']) {
    const gr = await Tools.runTool('prot-g-' + badPath, 'grep', { pattern: 'SECRET_VAL', path: badPath }, dir, null);
    assert.match(String(gr.error || ''), /Protected paths/i, `grep must block ${badPath}`);
   }
   for (const badDir of ['.git', '.ssh']) {
    const gl = await Tools.runTool('prot-gl-' + badDir, 'glob', { pattern: '*', path: badDir }, dir, null);
    assert.match(String(gl.error || ''), /Protected paths/i, `glob must block ${badDir}`);
   }
   const linkToGit = path.join(dir, 'innocent-link');
   fs.symlinkSync(path.join(dir, '.git'), linkToGit, process.platform === 'win32' ? 'junction' : 'dir');
   const grLink = await Tools.runTool('prot-link', 'grep', { pattern: 'SECRET_VAL', path: 'innocent-link' }, dir, null);
   assert.match(String(grLink.error || ''), /Protected paths/i, 'symlink to .git must be blocked');

   // Renderer AgentTools: protected paths require approval in both ask and auto, and never get an Always rule.
   const sb = { window: {}, console, Set, Map, RegExp, Date, JSON, Math, Number, String, Boolean, Array, Object, Error, Promise };
   sb.window = sb;
   sb.I18n = { t: k => k };
   sb.openghost = { platform: process.platform, tools: {} };
   loadRendererScript('agent-tools.js', sb);
   const A = sb.AgentTools;
   for (const tool of ['grep', 'glob']) {
    for (const p of ['.env', '.git', '.ssh', 'sub/cert.pem', '.env::$DATA', '~/.ssh']) {
     assert.equal(A.needsApproval(tool, { pattern: 'x', path: p }, { mode: 'ask', cwd: dir }), true, `${tool} ask ${p}`);
     assert.equal(A.needsApproval(tool, { pattern: 'x', path: p }, { mode: 'auto', cwd: dir }), true, `${tool} auto ${p}`);
     assert.equal(A.approvalRule(tool, { pattern: 'x', path: p }, { cwd: dir }), null, `${tool} no Always ${p}`);
    }
    assert.equal(A.needsApproval(tool, { pattern: 'x', path: '.' }, { mode: 'ask', cwd: dir }), false);
    assert.ok(A.approvalRule(tool, { pattern: 'x', path: '.' }, { cwd: dir }), `${tool} ordinary path keeps rule`);
   }
   // Ancestor named "secret" does not falsely mark project root as protected.
   const ancCwd = path.join(dir, 'secret', 'proj');
   assert.equal(A.needsApproval('grep', { pattern: 'x', path: '.' }, { mode: 'auto', cwd: ancCwd }), false);
   assert.equal(A.needsApproval('grep', { pattern: 'x', path: '.env' }, { mode: 'auto', cwd: ancCwd }), true);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
 });

 await check('audit #2: in-project junction/symlink pointing outside project is rejected by searchTarget', async () => {
  const outer = makeTempTree({ 'outside.txt': 'OUTSIDE_SECRET\n' });
  const proj = makeTempTree({ 'sub/inside.txt': 'INSIDE_OK\n' });
  const Module = require('node:module');
  const origLoad = Module._load;
  let Tools;
  try {
   Module._load = function (req, ...args) {
    if (req === 'electron') return { app: { getPath: () => os.tmpdir() }, net: {} };
    return origLoad.apply(this, [req, ...args]);
   };
   Tools = require(path.join(root, 'desktop', 'tools.js'));
  } finally { Module._load = origLoad; }
  try {
   fs.symlinkSync(outer, path.join(proj, 'ext-link'), process.platform === 'win32' ? 'junction' : 'dir');
   fs.symlinkSync(path.join(proj, 'sub'), path.join(proj, 'in-link'), process.platform === 'win32' ? 'junction' : 'dir');
   const grOut = await Tools.runTool('junc-g', 'grep', { pattern: 'OUTSIDE_SECRET', path: 'ext-link' }, proj, null);
   assert.match(String(grOut.error || ''), /links outside the project folder/i);
   const glOut = await Tools.runTool('junc-gl', 'glob', { pattern: '*', path: 'ext-link' }, proj, null);
   assert.match(String(glOut.error || ''), /links outside the project folder/i);
   if (rg) {
    const grIn = await Tools.runTool('junc-in', 'grep', { pattern: 'INSIDE_OK', path: 'in-link' }, proj, null);
    assert.equal(grIn.status, 'ok');
    assert.equal(grIn.shown, 1);
    const grDirect = await Tools.runTool('junc-direct', 'grep', { pattern: 'OUTSIDE_SECRET', path: outer }, proj, null);
    assert.equal(grDirect.status, 'ok');
    assert.equal(grDirect.shown, 1);
   }
  } finally {
   fs.rmSync(proj, { recursive: true, force: true });
   fs.rmSync(outer, { recursive: true, force: true });
  }
 });

 await check('audit #3 & #5: extractDenyPolicy handles path-scoped ask, plugin command/http hooks, and condition order', () => {
  const Module = require('node:module');
  const origLoad = Module._load;
  let Tools;
  try {
   Module._load = function (req, ...args) {
    if (req === 'electron') return { app: { getPath: () => os.tmpdir() }, net: {} };
    return origLoad.apply(this, [req, ...args]);
   };
   Tools = require(path.join(root, 'desktop', 'tools.js'));
  } finally { Module._load = origLoad; }
  const proj = path.join(os.tmpdir(), 'og-audit35-proj');

  // #3a: path-scoped `ask` rule excludes subfolder during parent search, allows when target is already inside subfolder.
  const askFolderRule = [{ on: true, event: 'PreToolUse', if: [{ field: 'path', op: 'inFolder', value: 'billing' }], then: [{ type: 'ask' }] }];
  const polRoot = Tools.extractDenyPolicy(askFolderRule, proj, 'grep', { target: proj });
  assert.equal(polRoot.unsupported, false);
  assert.equal(polRoot.all, false);
  assert.equal(polRoot.folders.length, 1);
  assert.ok(polRoot.folders[0].toLowerCase().endsWith('billing'));
  const polDirect = Tools.extractDenyPolicy(askFolderRule, proj, 'grep', { target: path.join(proj, 'billing') });
  assert.deepEqual(polDirect, { folders: [], all: false, unsupported: false });

  // #3b: non-inFolder path-scoped `ask` fails closed to unsupported; non-path `ask` does not block grep/glob.
  const askExt = [{ on: true, event: 'PreToolUse', if: [{ field: 'path', op: 'endsWith', value: '.sql' }], then: [{ type: 'ask' }] }];
  assert.equal(Tools.extractDenyPolicy(askExt, proj, 'grep').unsupported, true);
  const askToolWide = [{ on: true, event: 'PreToolUse', if: [{ field: 'tool', op: 'is', value: 'grep' }], then: [{ type: 'ask' }] }];
  assert.deepEqual(Tools.extractDenyPolicy(askToolWide, proj, 'grep'), { folders: [], all: false, unsupported: false });

  // #3c: plugin command/http hooks with path-scoped handler.if (e.g. Grep(secret/**)) fail closed for matching tool only.
  const pluginCmdScoped = [{ on: true, event: 'PreToolUse', matcher: 'Grep', ccIf: 'Grep(secret/**)', if: [], then: [{ type: 'command', command: 'guard.sh' }] }];
  assert.equal(Tools.extractDenyPolicy(pluginCmdScoped, proj, 'grep').unsupported, true);
  assert.equal(Tools.extractDenyPolicy(pluginCmdScoped, proj, 'glob').unsupported, false);
  const pluginHttpScoped = [{ on: true, event: 'PreToolUse', ccIf: 'Glob(private/**)', if: [], then: [{ type: 'http', url: 'https://guard.invalid' }] }];
  assert.equal(Tools.extractDenyPolicy(pluginHttpScoped, proj, 'glob').unsupported, true);
  assert.equal(Tools.extractDenyPolicy(pluginHttpScoped, proj, 'grep').unsupported, false);
  // Tool-wide plugin command hook (no path pattern) does not break grep/glob.
  const pluginWide = [{ on: true, event: 'PreToolUse', matcher: '*', if: [], then: [{ type: 'command', command: 'log.sh' }] }];
  assert.deepEqual(Tools.extractDenyPolicy(pluginWide, proj, 'grep'), { folders: [], all: false, unsupported: false });

  // #5: condition order (unusable path condition BEFORE inapplicable tool/command condition) must not block grep/glob.
  const bashRulePathFirst = [{
   on: true, event: 'PreToolUse',
   if: [{ field: 'path', op: 'endsWith', value: '.sh' }, { field: 'tool', op: 'is', value: 'run_bash' }],
   then: [{ type: 'deny' }],
  }];
  assert.deepEqual(Tools.extractDenyPolicy(bashRulePathFirst, proj, 'grep'), { folders: [], all: false, unsupported: false });
  assert.deepEqual(Tools.extractDenyPolicy(bashRulePathFirst, proj, 'glob'), { folders: [], all: false, unsupported: false });
  const cmdAfterPath = [{
   on: true, event: 'PreToolUse',
   if: [{ field: 'path', op: 'matches', value: '*.env' }, { field: 'command', op: 'startsWith', value: 'rm' }],
   then: [{ type: 'deny' }],
  }];
  assert.deepEqual(Tools.extractDenyPolicy(cmdAfterPath, proj, 'grep'), { folders: [], all: false, unsupported: false });
 });

 await check('audit #4: files named build/bin/dist/target are not hidden as heavy folders', async () => {
  const items = ['build', 'bin', 'dist', 'src/target', 'build/out.js', 'dist/bundle.js', 'src/dist/x.js'];
  const res = await streamEngine(items).globFiles({ pattern: '*' }, baseCtx(root, { scope: {}, physical: f => f, HEAVY: new Set(['build', 'bin', 'dist', 'target']) }));
  assert.deepEqual(globPaths(res), ['bin', 'build', 'dist', 'src/target']);
  if (rg) {
   const dir = makeTempTree({ build: 'HEAVY_FILE_OK\n', 'src/target': 'HEAVY_FILE_OK\n', 'build_dir/a.js': 'x\n', 'dist/hidden.js': 'HEAVY_FILE_OK\n' });
   try {
    const gr = await Search.grepFiles({ pattern: 'HEAVY_FILE_OK', output_mode: 'files' }, baseCtx(dir, { HEAVY: new Set(['build', 'bin', 'dist', 'target']) }));
    assert.equal(gr.shown, 2);
    assert.match(gr.text, /\bbuild\b/);
    assert.match(gr.text, /src\/target/);
    assert.doesNotMatch(gr.text, /dist\/hidden\.js/);
   } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  }
 });

 await check('audit #7: Linux ownChat scope and rg exclusions stay case-sensitive', () => {
  const fakeFs = { ...fs, readdirSync: () => [{ name: 'mine' }, { name: 'Mine' }] };
  const sandbox = {
   module: { exports: {} }, process: { platform: 'linux', env: process.env }, Buffer, setTimeout, clearTimeout, setImmediate,
   __dirname: path.join(root, 'desktop'),
   require: id => (id === 'node:fs' ? fakeFs : require(id)),
  };
  loadRendererScript('desktop/search.js', sandbox);
  const linuxSearch = sandbox.module.exports;
  const dir = path.join(os.tmpdir(), 'og-linux-chat-case');
  const chatsRoot = path.join(dir, 'chats');
  const scope = { chatsRoot, ownChat: 'mine' };
  assert.equal(linuxSearch.withinScope(path.join(chatsRoot, 'mine', 'ok.js'), scope, {}), true);
  assert.equal(linuxSearch.withinScope(path.join(chatsRoot, 'Mine', 'other.js'), scope, {}), false);
  const args = linuxSearch.buildRgGlobArgs({}, baseCtx(dir, { scope }));
  assert.ok(args.includes('!/chats/Mine'), 'Linux rg args must exclude differently-cased sibling chat folder');
  assert.ok(!args.includes('!/chats/mine'), 'Linux rg args must keep ownChat folder');
 });

 await check('final-audit #1: globToRegex is ReDoS-safe and preserves glob semantics', () => {
  const evil = ('**a').repeat(8) + 'b';
  const matcher = Search.globToRegex(evil);
  assert.equal(typeof matcher, 'function');
  const started = Date.now();
  assert.equal(matcher('a'.repeat(120)), false);
  assert.equal(matcher('a'.repeat(120) + 'b'), true);
  assert.ok(Date.now() - started < 200, `ReDoS glob took too long: ${Date.now() - started}ms`);

  // Excessive brace expansion is rejected cleanly instead of blowing up memory/CPU.
  assert.equal(Search.globToRegex('{a,b}'.repeat(10)), null);
  assert.equal(Search.globToRegex('[]'), null);
  assert.equal(Search.globToRegex('[!a-c].js')('d.js'), true);
  assert.equal(Search.globToRegex('[!a-c].js')('b.js'), false);
  assert.equal(Search.globToRegex('a/**/b.js')('a/b.js'), true);
  assert.equal(Search.globToRegex('a/**/b.js')('a/x/y/b.js'), true);
  assert.equal(Search.globToRegex('a/**/b.js')('a/xb.js'), false);
 });

 await check('final-audit #2: absolute path with ".." cannot bypass Ask approval in AgentTools', () => {
  for (const [platform, cwd, escaped, stayed] of [
   ['win32', 'C:\\work\\proj', 'C:\\work\\proj\\..\\outside\\leak.txt', 'C:\\work\\proj\\sub\\..\\ok.txt'],
   ['linux', '/tmp/proj', '/tmp/proj/../outside/leak.txt', '/tmp/proj/sub/../ok.txt'],
  ]) {
   const sb = { window: {}, console, Set, Map, RegExp, Date, JSON, Math, Number, String, Boolean, Array, Object, Error, Promise };
   sb.window = sb;
   sb.I18n = { t: k => k };
   sb.openghost = { platform, tools: {} };
   loadRendererScript('agent-tools.js', sb);
   const A = sb.AgentTools;
   assert.equal(A.inside(cwd, escaped), false, `${platform}: escaped path must not be inside`);
   assert.equal(A.inside(cwd, stayed), true, `${platform}: normalized inner path must be inside`);
   for (const tool of ['grep', 'glob', 'read_file', 'list_files']) {
    assert.equal(A.needsApproval(tool, { pattern: 'x', path: escaped }, { mode: 'ask', cwd }), true, `${platform} ${tool} ask escaped`);
    assert.equal(A.needsApproval(tool, { pattern: 'x', path: stayed }, { mode: 'ask', cwd }), false, `${platform} ${tool} ask stayed`);
   }
  }
 });

 await check('final-audit #3 & #4: helpers.js preserves outcome for PlanProof and Send now cuts/holds grep & glob', async () => {
  const cancelledIds = [];
  let releaseRun = null;
  let nextResult = null;
  const sb = {
   window: {}, console, Set, Map, RegExp, Date, JSON, Math, Number, String, Boolean, Array, Object, Error, Promise,
   AbortController, setTimeout, clearTimeout, queueMicrotask,
   I18n: { t: k => k },
   AgentLine: { show() {}, deed: () => ({ verb: 'search', what: '' }) },
   Usage: { parts: () => null },
   Skills: { blocks: () => '' },
   Providers: {},
   document: { createElement: () => ({ classList: { add() {}, remove() {}, toggle() {} }, append() {}, querySelector: () => null }) },
  };
  sb.window = sb;
  sb.openghost = {
   platform: process.platform,
   tools: {
    run: () => nextResult !== null ? Promise.resolve(nextResult) : new Promise(r => { releaseRun = r; }),
    cancel: id => { cancelledIds.push(id); if (releaseRun) { const fn = releaseRun; releaseRun = null; fn({ status: 'cancelled', cancelled: true, shown: 0, text: '(Search cancelled.)' }); } },
   },
  };
  loadRendererScript('agent-tools.js', sb);
  sb.AgentTools = sb.window.AgentTools;
  loadRendererScript('agent-plan.js', sb);
  sb.AgentPlan = sb.window.AgentPlan;
  loadRendererScript('plan-proof.js', sb);
  sb.PlanProof = sb.window.PlanProof;
  loadRendererScript('chat.js', sb);
  sb.Chat = sb.window.Chat;
  loadRendererScript('helpers.js', sb);

  const chat = Object.create(sb.Chat.prototype);
  Object.assign(chat, {
   settings: { mode: 'auto' },
   library: { permissions: async () => [] },
   tools: 0,
   helpersOn: true,
   cwd: () => root,
   modeOf: () => 'auto',
   attachedFiles: () => ({}),
   seat: () => null,
   browserOf: () => null,
   ruleBefore: async () => null,
   rulePermission: async () => null,
   say() {},
   showGhost() {},
  });
  const conv = { id: 'c1', record: { id: 'c1', folder: root } };
  const view = { status: {} };

  // #3: helpers.js wrapper forwards 5th argument `outcome` so timeout-with-0-hits reaches PlanProof intact.
  nextResult = { status: 'partial', reason: 'timeout', timedOut: true, incomplete: true, shown: 0, empty: false, text: '(Search timed out after 30 s; results may be incomplete.)' };
  const turn1 = { controller: new AbortController(), queue: [], approvals: new Set(), step: new AbortController() };
  const outcome = {};
  const text = await chat.useTool(conv, turn1, view, { id: 'call-1', function: { name: 'grep', arguments: JSON.stringify({ pattern: 'x' }) } }, outcome);
  assert.equal(outcome.notDone, true, 'helpers.js wrapper must preserve outcome.notDone');
  assert.equal(outcome.meta?.worked, false, 'helpers.js wrapper must preserve outcome.meta.worked');
  assert.equal(outcome.meta?.empty, false, 'helpers.js wrapper must preserve outcome.meta.empty');
  const proof = sb.PlanProof.read('grep', JSON.stringify({ pattern: 'x' }), text, { worked: outcome.meta.worked, meta: outcome.meta });
  assert.equal(proof.worked, false);
  assert.equal(proof.empty, false);
  assert.equal(proof.shown, 0);

  // #4: Send now cancels an in-flight grep and holds queued glob calls.
  nextResult = null;
  const turn2 = { controller: new AbortController(), queue: [], approvals: new Set(), step: new AbortController() };
  conv.turn = turn2;
  const inFlight = chat.useTool(conv, turn2, view, { id: 'call-2', function: { name: 'grep', arguments: JSON.stringify({ pattern: 'slow' }) } }, {});
  await new Promise(r => setTimeout(r, 15));
  assert.ok(turn2.tool, 'grep call should be active');
  turn2.queue.push('stop and do something else');
  chat.sendNow(conv);
  const cutResult = await inFlight;
  assert.equal(cancelledIds.length, 1, 'Send now must call AgentTools.cancel on running grep');
  assert.match(String(cutResult), /new message|stopped|interrupted/i);
  assert.equal(chat.heldForMessage(turn2, 'grep'), true, 'Send now must hold queued grep');
  assert.equal(chat.heldForMessage(turn2, 'glob'), true, 'Send now must hold queued glob');
 });

 await check('all-seams integration: AgentLine.deed, AgentTools.describe, Rules asClaude/fromClaude, AutoJudge red-line', () => {
  const sb = { window: {}, console, Set, Map, RegExp, Date, JSON, Math, Number, String, Boolean, Array, Object, Error, Promise };
  sb.window = sb;
  sb.I18n = { t: k => k };
  sb.openghost = { platform: process.platform, tools: {} };
  loadRendererScript('agent-tools.js', sb);
  sb.AgentTools = sb.window.AgentTools;
  loadRendererScript('agent-line.js', sb);
  sb.AgentLine = sb.window.AgentLine;
  loadRendererScript('rules.js', sb);
  sb.Rules = sb.window.Rules;
  loadRendererScript('auto-judge.js', sb);
  sb.AutoJudge = sb.window.AutoJudge;

  // AgentLine.deed & AgentTools.describe
  const deedGrep = sb.AgentLine.deed('grep', { pattern: 'needle' }, root);
  const deedGlob = sb.AgentLine.deed('glob', { pattern: '*.js' }, root);
  assert.ok(deedGrep && deedGrep.verb && deedGrep.what.includes('needle'));
  assert.ok(deedGlob && deedGlob.verb && deedGlob.what.includes('*.js'));
  const descGrep = sb.AgentTools.describe('grep', { pattern: 'needle', path: '.env' }, root);
  assert.equal(descGrep.kind, 'file');
  assert.equal(descGrep.effect, 'read');
  assert.match(descGrep.quote, /needle/);

  // Rules.asClaude / fromClaude round-trip for grep & glob
  const ccGrep = sb.Rules.asClaude('grep', { pattern: 'foo', path: 'src', include: '*.js', output_mode: 'files', limit: 25, case_sensitive: false, context: 2, literal: true });
  assert.equal(ccGrep.tool_name, 'Grep');
  assert.equal(ccGrep.tool_input.output_mode, 'files_with_matches');
  assert.equal(ccGrep.tool_input.glob, '*.js');
  assert.equal(ccGrep.tool_input.head_limit, 25);
  assert.equal(ccGrep.tool_input['-i'], true);
  assert.equal(ccGrep.tool_input['-C'], 2);
  const backGrep = sb.Rules.fromClaude('grep', { ...ccGrep.tool_input, path: 'safe' }, { pattern: 'foo', path: 'src' });
  assert.equal(backGrep.path, 'safe');
  assert.equal(backGrep.output_mode, 'files');
  assert.equal(backGrep.include, '*.js');
  assert.equal(backGrep.limit, 25);
  assert.equal(backGrep.case_sensitive, false);
  const ccGlob = sb.Rules.asClaude('glob', { pattern: '**/*.ts', path: 'src', hidden: true, no_ignore: true, limit: 50 });
  assert.equal(ccGlob.tool_name, 'Glob');
  const backGlob = sb.Rules.fromClaude('glob', { ...ccGlob.tool_input, pattern: 'src/*.ts' }, { pattern: '**/*.ts' });
  assert.equal(backGlob.pattern, 'src/*.ts');
  assert.equal(backGlob.hidden, true);

  // AutoJudge fails closed (hard red-line) for grep/glob so protected paths in Auto mode always ask the user.
  assert.equal(sb.AutoJudge.isHardRedLine('grep', { pattern: 'x', path: '.env' }, { cwd: root }), true);
  assert.equal(sb.AutoJudge.isHardRedLine('glob', { pattern: '*', path: '.git' }, { cwd: root }), true);

  // L4: glob.no_ignore schema description clearly refers to ignored files, not .gitignore files themselves.
  const globSchema = sb.AgentTools.schemas.find(s => s.function.name === 'glob');
  assert.match(globSchema.function.parameters.properties.no_ignore.description, /ignored by \.gitignore/i);
 });

 await check('T1: findRipgrep resolves relative RIPGREP_PATH to one stable absolute path across probe, types, and search', async () => {
  const probed = [];
  const existsChecked = [];
  const relCandidate = path.join('.', 'bin', 'fake-rg');
  const expectedAbs = path.resolve(relCandidate);
  const found = await Search.findRipgrep({
   env: { RIPGREP_PATH: relCandidate },
   existsSync: p => { existsChecked.push(p); return p === expectedAbs; },
   runProbe: p => { probed.push(p); return p === expectedAbs; },
  });
  assert.equal(found, expectedAbs);
  assert.equal(path.isAbsolute(found), true);
  assert.deepEqual(existsChecked, [expectedAbs]);
  assert.deepEqual(probed, [expectedAbs]);

  // Verify the same absolute executable is passed to --type-list and search across different cwds.
  const seenExes = [];
  const makeChild = stdoutBuf => {
   const child = new EventEmitter();
   child.stdout = new EventEmitter();
   child.stderr = new EventEmitter();
   child.stderr.setEncoding = () => {};
   child.kill = () => { child.killed = true; setImmediate(() => child.emit('close', null)); };
   setImmediate(() => {
    child.stdout.emit('data', stdoutBuf);
    if (!child.killed) child.emit('close', 0);
   });
   return child;
  };
  const sandbox = {
   module: { exports: {} },
   process: { platform: process.platform, env: process.env, resourcesPath: process.resourcesPath },
   Buffer, setTimeout, clearTimeout, setImmediate,
   __dirname: path.join(root, 'desktop'),
   require: id => id === 'node:child_process' ? {
    spawn: (exe, argv) => {
     seenExes.push({ exe, argv });
     return makeChild(Buffer.from(`${JSON.stringify({ type: 'match', data: { path: { text: 'a.js' }, line_number: 1, lines: { text: 'hit\n' }, submatches: [{ start: 0, end: 3 }] } })}\n`));
    },
    spawnSync: (exe, argv) => {
     seenExes.push({ exe, sync: true, argv });
     return { status: 0, stdout: 'js: *.js\n' };
    },
   } : require(id),
  };
  loadRendererScript('desktop/search.js', sandbox);
  const engine = sandbox.module.exports;
  const dirA = fs.mkdtempSync(path.join(os.tmpdir(), 'og-t1-a-'));
  const dirB = fs.mkdtempSync(path.join(os.tmpdir(), 'og-t1-b-'));
  try {
   fs.writeFileSync(path.join(dirA, 'a.js'), 'hit\n');
   fs.writeFileSync(path.join(dirB, 'a.js'), 'hit\n');
   await engine.grepFiles({ pattern: 'hit', type: 'js' }, baseCtx(dirA, { rgPath: found, targetFile: path.join(dirA, 'a.js') }));
   await engine.grepFiles({ pattern: 'hit', type: 'js' }, baseCtx(dirB, { rgPath: found }));
   assert.ok(seenExes.length >= 3);
   for (const call of seenExes) {
    assert.equal(call.exe, expectedAbs);
    assert.equal(path.isAbsolute(call.exe), true);
   }
  } finally {
   fs.rmSync(dirA, { recursive: true, force: true });
   fs.rmSync(dirB, { recursive: true, force: true });
  }
 });

 await check('T2: POSIX path classification in agent-tools matches native POSIX semantics (literal backslashes)', () => {
  const sb = { window: {}, console, Set, Map, RegExp, Date, JSON, Math, Number, String, Boolean, Array, Object, Error, Promise };
  sb.window = sb;
  sb.I18n = { t: k => k };
  sb.openghost = { platform: 'linux', tools: {} };
  loadRendererScript('agent-tools.js', sb);
  const AT = sb.window.AgentTools;
  const cwd = '/project';
  const cases = [
   { input: '/other\\..\\project/secret.txt', inside: false, ask: true },
   { input: '/outside/file.js', inside: false, ask: true },
   { input: 'sub\\..\\other', inside: true, ask: false, label: 'sub\\..\\other' },
   { input: '~\\literal', inside: true, ask: false, label: '~\\literal' },
   { input: '/project/src/app.js', inside: true, ask: false, label: 'app.js' },
   { input: '/project/dir\\file.js', inside: true, ask: false, label: 'dir\\file.js' },
  ];
  for (const tc of cases) {
   assert.equal(AT.inside(cwd, tc.input), tc.inside, `inside(${tc.input})`);
   assert.equal(AT.needsApproval('grep', { pattern: 'x', path: tc.input }, { mode: 'ask', cwd }), tc.ask, `ask(${tc.input})`);
   if (tc.label) {
    const desc = AT.describe('grep', { pattern: 'x', path: tc.input }, cwd);
    assert.equal(desc.places[0].label, tc.label, `describe label(${tc.input})`);
   }
  }
 });

 if (rg) {
  await check('F1: grep --type gives identical folder and explicit-file results for case and extension aliases', async () => {
   const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'og-f1-'));
   try {
    const files = ['demo.js', 'DEMO.JS', 'app.jsx', 'mod.mjs', 'util.cjs'];
    for (const f of files) fs.writeFileSync(path.join(dir, f), `const ${f.replace(/\W/g, '_')} = "NEEDLE";\n`);
    const folderRes = await Search.grepFiles({ pattern: 'NEEDLE', type: 'js', output_mode: 'files' }, baseCtx(dir));
    assert.equal(folderRes.status, 'ok');
    const folderSet = new Set(folderRes.text.split(/\r?\n/).slice(2).map(s => s.trim()).filter(Boolean));
    for (const f of files) {
     const fileRes = await Search.grepFiles({ pattern: 'NEEDLE', type: 'js', output_mode: 'files' }, baseCtx(dir, { targetFile: path.join(dir, f) }));
     assert.equal(fileRes.status, 'ok');
     assert.equal(fileRes.shown > 0, folderSet.has(f), `folder vs explicit file mismatch for ${f}`);
    }
    // Specifically verify DEMO.JS does not diverge and aliases match identically.
    const aliasFolder = await Search.grepFiles({ pattern: 'NEEDLE', type: 'jsx', output_mode: 'files' }, baseCtx(dir));
    const aliasFile = await Search.grepFiles({ pattern: 'NEEDLE', type: 'jsx', output_mode: 'files' }, baseCtx(dir, { targetFile: path.join(dir, 'app.jsx') }));
    assert.equal(aliasFolder.shown > 0, aliasFile.shown > 0);
   } finally {
    fs.rmSync(dir, { recursive: true, force: true });
   }
  });
 } else {
  skipped++;
 }

 await check('F2: hooks receive structural outcome for grep/glob in main chat and helpers', async () => {
  let nextResult = null;
  const hookEvents = [];
  const sb = {
   window: {}, document: { createElement: () => ({ className: '', style: {}, append() {}, appendChild() {}, querySelector: () => null, querySelectorAll: () => [], addEventListener() {}, setAttribute() {}, remove() {} }), querySelector: () => null, querySelectorAll: () => [] },
   console, Set, Map, WeakMap, RegExp, Date, JSON, Math, Number, String, Boolean, Array, Object, Error, Promise, AbortController, setTimeout, clearTimeout,
   CustomEvent: class CustomEvent { constructor(type, opts) { this.type = type; this.detail = opts?.detail; } },
   dispatchEvent() {},
   performance: { now: () => Date.now() },
  };
  sb.window = sb;
  sb.I18n = { t: k => k };
  sb.Rules = { all: () => [] };
  sb.Desk = { holder: () => null, claim() {}, release() {} };
  sb.openghost = {
   platform: process.platform,
   tools: {
    environment: async () => ({ shell: 'powershell', git: true, ripgrep: true }),
    run: async () => nextResult,
    cancel: () => {},
   },
  };
  loadRendererScript('agent-tools.js', sb);
  sb.AgentTools = sb.window.AgentTools;
  loadRendererScript('agent-line.js', sb);
  sb.AgentLine = sb.window.AgentLine;
  loadRendererScript('chat.js', sb);
  loadRendererScript('helpers.js', sb);

  const chat = Object.create(sb.Chat.prototype);
  Object.assign(chat, {
   tools: 0,
   modeOf: () => 'full',
   cwd: () => root,
   attachedFiles: () => ({}),
   seat: () => null,
   browserOf: () => null,
   ruleBefore: async () => null,
   rulePermission: async () => null,
   rules: async (_conv, _turn, event, facts, agent) => {
    hookEvents.push({ event, facts, agent });
    return null;
   },
   stepFacts: (name, args) => ({ tool_name: name === 'glob' ? 'Glob' : name === 'grep' ? 'Grep' : name, path: args?.path || '' }),
   say() {},
   showGhost() {},
  });
  const conv = { id: 'c-f2', record: { id: 'c-f2', folder: root } };
  const view = { status: {} };

  // 1. Successful glob returning Error-handling.js -> PostToolUse (not Failure).
  nextResult = { status: 'ok', reason: '', shown: 1, empty: false, cancelled: false, timedOut: false, incomplete: false, text: 'Error-handling.js' };
  const turn1 = { controller: new AbortController(), queue: [], approvals: new Set(), step: new AbortController(), ruleSteps: new Map() };
  const out1 = {};
  const res1 = await chat.useTool(conv, turn1, view, { id: 'c1', function: { name: 'glob', arguments: JSON.stringify({ pattern: 'Error*' }) } }, out1);
  await chat.ruleAfter(conv, turn1, turn1.ruleSteps.get('c1'), res1, null, out1);
  assert.equal(hookEvents.at(-1).event, 'PostToolUse');

  // 2. Raw cancelled search -> NO hook executed.
  const countBeforeCancel = hookEvents.length;
  nextResult = { status: 'cancelled', reason: 'cancelled', shown: 0, empty: false, cancelled: true, timedOut: false, incomplete: false, text: '(Search cancelled.)' };
  const out2 = {};
  const res2 = await chat.useTool(conv, turn1, view, { id: 'c2', function: { name: 'grep', arguments: JSON.stringify({ pattern: 'x' }) } }, out2);
  await chat.ruleAfter(conv, turn1, turn1.ruleSteps.get('c2'), res2, null, out2);
  assert.equal(hookEvents.length, countBeforeCancel, 'cancelled search must not trigger PostToolUse or PostToolUseFailure');

  // 3. Full timeout with 0 hits -> PostToolUseFailure with reason=timeout.
  nextResult = { status: 'partial', reason: 'timeout', shown: 0, empty: false, cancelled: false, timedOut: true, incomplete: true, text: '(Search timed out after 30 s; results may be incomplete.)' };
  const out3 = {};
  const res3 = await chat.useTool(conv, turn1, view, { id: 'c3', function: { name: 'grep', arguments: JSON.stringify({ pattern: 'x' }) } }, out3);
  await chat.ruleAfter(conv, turn1, turn1.ruleSteps.get('c3'), res3, null, out3);
  assert.equal(hookEvents.at(-1).event, 'PostToolUseFailure');
  assert.equal(hookEvents.at(-1).facts.extra.reason, 'timeout');

  // 4. Partial non-empty timeout -> PostToolUse with partial=true preserved.
  nextResult = { status: 'partial', reason: 'timeout', shown: 2, empty: false, cancelled: false, timedOut: true, incomplete: true, text: 'Found 2 matches\n\na.js\n  Line 1: x' };
  const out4 = {};
  const res4 = await chat.useTool(conv, turn1, view, { id: 'c4', function: { name: 'grep', arguments: JSON.stringify({ pattern: 'x' }) } }, out4);
  await chat.ruleAfter(conv, turn1, turn1.ruleSteps.get('c4'), res4, null, out4);
  assert.equal(hookEvents.at(-1).event, 'PostToolUse');
  assert.equal(hookEvents.at(-1).facts.extra.tool_response.partial, true);
  assert.equal(hookEvents.at(-1).facts.extra.tool_response.reason, 'timeout');

  // 5. Same path through helperTool -> Error-handling.js goes to PostToolUse.
  nextResult = { status: 'ok', reason: '', shown: 1, empty: false, cancelled: false, timedOut: false, incomplete: false, text: 'Error-handling.js' };
  const helperTurn = { controller: new AbortController(), ruleSteps: new Map() };
  const helper = { id: 'h1', title: 'Scout', state: 'working', log: [], files: new Set(), conv: { id: 'hc1', turn: helperTurn, record: { id: 'hc1', folder: root } }, controller: helperTurn.controller };
  const outH = {};
  const resH = await chat.helperTool(conv, helper, { id: 'hc-1', function: { name: 'glob', arguments: JSON.stringify({ pattern: 'Error*' }) } }, outH);
  await chat.ruleAfter(conv, helperTurn, helperTurn.ruleSteps.get('hc-1'), resH, { id: 'h1' }, outH);
  assert.equal(hookEvents.at(-1).event, 'PostToolUse');
  assert.deepEqual(hookEvents.at(-1).agent, { id: 'h1' });
 });

 await check('F3: stopHelper and stopHelpers cancel active helper search IPC exactly once without touching sibling or finished calls', async () => {
  const cancelledIds = [];
  const resolvers = new Map();
  const sb = {
   window: {}, document: { createElement: () => ({ className: '', style: {}, append() {}, appendChild() {}, querySelector: () => null, querySelectorAll: () => [], addEventListener() {}, setAttribute() {}, remove() {} }), querySelector: () => null, querySelectorAll: () => [] },
   console, Set, Map, WeakMap, RegExp, Date, JSON, Math, Number, String, Boolean, Array, Object, Error, Promise, AbortController, setTimeout, clearTimeout,
   CustomEvent: class CustomEvent { constructor(type, opts) { this.type = type; this.detail = opts?.detail; } },
   dispatchEvent() {},
   performance: { now: () => Date.now() },
  };
  sb.window = sb;
  sb.I18n = { t: k => k };
  sb.Desk = { holder: () => null, claim() {}, release() {} };
  sb.openghost = {
   platform: process.platform,
   tools: {
    environment: async () => ({ shell: 'powershell', git: true, ripgrep: true }),
    run: (id, name) => new Promise(resolve => {
     if (name === 'list_files') { resolve({ path: '.', text: 'a.js' }); return; }
     resolvers.set(id, resolve);
    }),
    cancel: id => cancelledIds.push(id),
   },
  };
  loadRendererScript('agent-tools.js', sb);
  sb.AgentTools = sb.window.AgentTools;
  loadRendererScript('agent-line.js', sb);
  sb.AgentLine = sb.window.AgentLine;
  loadRendererScript('chat.js', sb);
  loadRendererScript('helpers.js', sb);

  const chat = Object.create(sb.Chat.prototype);
  Object.assign(chat, {
   tools: 0,
   modeOf: () => 'full',
   cwd: () => root,
   attachedFiles: () => ({}),
   browserOf: () => null,
   ruleBefore: async () => null,
   rulePermission: async () => null,
  });
  const makeHelper = id => {
   const controller = new AbortController();
   const turn = { controller, ruleSteps: new Map() };
   return { id, title: id, state: 'working', log: [], files: new Set(), controller, conv: { id: `conv-${id}`, turn, record: { id: `conv-${id}`, folder: root } } };
  };
  const hA = makeHelper('hA');
  const hB = makeHelper('hB');
  const hC = makeHelper('hC');
  const parent = { id: 'p1', record: { id: 'p1', folder: root }, helpers: [hA, hB, hC] };

  // hC finishes normally first; stopping hC later must NOT cancel its already-finished tool id.
  const resC = await chat.helperTool(parent, hC, { id: 'call-c', function: { name: 'list_files', arguments: '{}' } }, {});
  assert.match(resC, /a\.js/);
  chat.stopHelper(parent, hC, 'user');
  assert.equal(cancelledIds.length, 0, 'completed helper tool must not be cancelled on later stop');

  // hA runs grep and hB runs glob concurrently.
  const runA = chat.helperTool(parent, hA, { id: 'call-a', function: { name: 'grep', arguments: JSON.stringify({ pattern: 'slow' }) } }, {});
  const runB = chat.helperTool(parent, hB, { id: 'call-b', function: { name: 'glob', arguments: JSON.stringify({ pattern: '**/*' }) } }, {});
  await new Promise(r => setTimeout(r, 15));
  const idA = hA.conv.turn.tool;
  const idB = hB.conv.turn.tool;
  assert.ok(idA && idB && idA !== idB);

  // Stop only hA -> cancels only idA once; hB stays untouched.
  chat.stopHelper(parent, hA, 'user');
  await runA;
  assert.deepEqual(cancelledIds, [idA]);
  assert.equal(hB.conv.turn.tool, idB);

  // Stop all helpers -> cancels idB once; idA is not cancelled a second time.
  chat.stopHelpers(parent);
  await runB;
  assert.deepEqual(cancelledIds, [idA, idB]);
 });

 await check('F4: POSIX filenames with newline and literal backslash keep exact identity across count, files, content, and glob', async () => {
  const makeChild = stdoutBuf => {
   const child = new EventEmitter();
   child.stdout = new EventEmitter();
   child.stderr = new EventEmitter();
   child.stderr.setEncoding = () => {};
   child.kill = () => { child.killed = true; setImmediate(() => child.emit('close', null)); };
   setImmediate(() => {
    child.stdout.emit('data', stdoutBuf);
    if (!child.killed) child.emit('close', 0);
   });
   return child;
  };
  const loadPosixSearch = spawnFn => {
   const sandbox = {
    module: { exports: {} },
    process: { platform: 'linux', env: process.env, resourcesPath: process.resourcesPath },
    Buffer, setTimeout, clearTimeout, setImmediate,
    __dirname: path.join(root, 'desktop'),
    require: id => {
     if (id === 'node:child_process') return { spawn: spawnFn, spawnSync: () => ({ status: 1, stdout: '' }) };
     if (id === 'node:path') return path.posix;
     return require(id);
    },
   };
   loadRendererScript('desktop/search.js', sandbox);
   return sandbox.module.exports;
  };
  const posixCtx = { cwd: '/repo', targetDir: '/repo', rgPath: '/usr/bin/rg', scope: {}, physical: f => f, HEAVY: new Set() };

  // count mode: <path>\0<count>\n even when <path> contains \n or literal \
  const countEngine = loadPosixSearch(() => makeChild(
   Buffer.from('normal.js\x002\na\nb.js\x003\nfoo\\bar.js\x001\n', 'utf8')
  ));
  const countRes = await countEngine.grepFiles({ pattern: 'x', output_mode: 'count' }, posixCtx);
  assert.equal(countRes.status, 'ok');
  assert.equal(countRes.shown, 3);
  assert.equal(countRes.total, 6);
  assert.ok(countRes.text.includes('normal.js: 2'));
  assert.ok(countRes.text.includes('"a\\nb.js": 3'), `expected reversible LF name, got: ${countRes.text}`);
  assert.ok(countRes.text.includes('foo\\bar.js: 1'), `expected literal backslash preserved, got: ${countRes.text}`);

  // files mode
  const filesEngine = loadPosixSearch(() => makeChild(
   Buffer.from('normal.js\0a\nb.js\0foo\\bar.js\0', 'utf8')
  ));
  const filesRes = await filesEngine.grepFiles({ pattern: 'x', output_mode: 'files' }, posixCtx);
  assert.equal(filesRes.shown, 3);
  assert.ok(filesRes.text.includes('"a\\nb.js"'));
  assert.ok(filesRes.text.includes('foo\\bar.js'));

  // content mode
  const jsonLines = ['normal.js', 'a\nb.js', 'foo\\bar.js'].map(name => JSON.stringify({
   type: 'match',
   data: { path: { text: name }, line_number: 1, lines: { text: 'x\n' }, submatches: [{ start: 0, end: 1 }] },
  })).join('\n') + '\n';
  const contentEngine = loadPosixSearch(() => makeChild(Buffer.from(jsonLines, 'utf8')));
  const contentRes = await contentEngine.grepFiles({ pattern: 'x', output_mode: 'content' }, posixCtx);
  assert.equal(contentRes.shown, 3);
  assert.ok(contentRes.text.includes('"a\\nb.js"'));
  assert.ok(contentRes.text.includes('foo\\bar.js'));

  // glob mode
  const globEngine = loadPosixSearch(() => makeChild(
   Buffer.from('normal.js\0a\nb.js\0foo\\bar.js\0', 'utf8')
  ));
  const globRes = await globEngine.globFiles({ pattern: '*.js' }, posixCtx);
  assert.equal(globRes.shown, 3);
  assert.ok(globRes.text.includes('"a\\nb.js"'));
  assert.ok(globRes.text.includes('foo\\bar.js'));
 });

 await check('F5: disjoint inFolder AND-conditions are inapplicable, nested narrows, unknown stays fail-closed', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'og-f5-'));
  const dirA = path.join(dir, 'alpha');
  const dirB = path.join(dir, 'beta');
  const childA = path.join(dirA, 'nested');
  fs.mkdirSync(childA, { recursive: true });
  fs.mkdirSync(dirB, { recursive: true });
  fs.writeFileSync(path.join(dir, 'ok.txt'), 'FINDME\n');
  fs.writeFileSync(path.join(childA, 'secret.txt'), 'FINDME\n');
  try {
   const loadToolsWithRules = rules => {
    const mockElectron = { app: { getPath: () => dir, isPackaged: false }, clipboard: {}, nativeImage: {}, shell: {} };
    const Module = require('node:module');
    const origLoad = Module._load;
    const toolsPath = path.join(root, 'desktop', 'tools.js');
    const rulesPath = path.join(root, 'desktop', 'rules.js');
    const pluginsPath = path.join(root, 'desktop', 'plugins.js');
    delete require.cache[toolsPath];
    Module._load = function (request, parent, isMain) {
     if (request === 'electron') return mockElectron;
     if (parent && parent.filename === toolsPath && request === './rules') {
      return { read: () => ({ rules }), project: () => ({ rules: [], trusted: true }) };
     }
     if (parent && parent.filename === toolsPath && request === './plugins') {
      return { allowedHooks: () => ({ ok: true, hooks: [] }) };
     }
     return origLoad.apply(this, arguments);
    };
    try { return require(toolsPath); } finally { Module._load = origLoad; delete require.cache[toolsPath]; }
   };

   // 1. Disjoint sibling inFolder AND -> inapplicable, normal search works.
   const tDisjoint = loadToolsWithRules([{
    on: true, event: 'PreToolUse', matcher: 'Grep',
    if: [{ field: 'path', op: 'inFolder', value: dirA }, { field: 'path', op: 'inFolder', value: dirB }],
    then: [{ type: 'deny' }],
   }]);
   const rDisjoint = await tDisjoint.runTool('f5-1', 'grep', { pattern: 'FINDME' }, dir);
   assert.equal(rDisjoint.error, undefined, `disjoint AND should not fail-closed: ${rDisjoint.error}`);
   assert.ok(rDisjoint.shown >= 1);

   // 2. Nested inFolder AND -> narrows to childA (blocks childA, allows root ok.txt).
   const tNested = loadToolsWithRules([{
    on: true, event: 'PreToolUse', matcher: 'Grep',
    if: [{ field: 'path', op: 'inFolder', value: dirA }, { field: 'path', op: 'inFolder', value: childA }],
    then: [{ type: 'deny' }],
   }]);
   const rNested = await tNested.runTool('f5-2', 'grep', { pattern: 'FINDME', output_mode: 'files' }, dir);
   assert.equal(rNested.error, undefined);
   assert.ok(rNested.text.includes('ok.txt'));
   assert.ok(!rNested.text.includes('secret.txt'));

   // 3. Same folder inFolder AND -> blocks dirA.
   const tSame = loadToolsWithRules([{
    on: true, event: 'PreToolUse', matcher: 'Grep',
    if: [{ field: 'path', op: 'inFolder', value: dirA }, { field: 'path', op: 'inFolder', value: dirA }],
    then: [{ type: 'deny' }],
   }]);
   const rSame = await tSame.runTool('f5-3', 'grep', { pattern: 'FINDME', output_mode: 'files' }, dir);
   assert.equal(rSame.error, undefined);
   assert.ok(!rSame.text.includes('secret.txt'));

   // 4. Unknown path op -> still fail-closed (unsupported).
   const tUnknown = loadToolsWithRules([{
    on: true, event: 'PreToolUse', matcher: 'Grep',
    if: [{ field: 'path', op: 'matches', value: '.*secret.*' }],
    then: [{ type: 'deny' }],
   }]);
   const rUnknown = await tUnknown.runTool('f5-4', 'grep', { pattern: 'FINDME' }, dir);
   assert.match(String(rUnknown.error || ''), /cannot be applied to a search/i);
  } finally {
   fs.rmSync(dir, { recursive: true, force: true });
  }
 });

 console.log(`search-tools: ${passed} passed, ${failed} failed${skipped ? `, ${skipped} skipped (rg not in PATH)` : ''}`);
 if (failed) process.exit(1);
})();
