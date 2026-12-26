'use strict';

// Native file-content (grep) and file-path (glob) search powered by a single ripgrep (rg) engine.
// Architecture: one policy source (desktop/rules.js via desktop/tools.js) -> one rg engine (native .gitignore,
// --no-config, --no-messages, bounded raw output) -> one post-filter & 32 KiB formatter.

const { spawn, spawnSync } = require('node:child_process');
const fs = require('node:fs');
const { performance } = require('node:perf_hooks');
const path = require('node:path');

const DEFAULTS = Object.freeze({
 grepLimit: 250,
 grepMaxLimit: 500,
 globLimit: 100,
 globMaxLimit: 500,
 globScanCap: 2000,
 maxContext: 3,
 maxLineChars: 2000,
 maxOutputBytes: 32 * 1024,
 maxRecordBytes: 8 * 1024 * 1024,
 maxRawBytes: 20000000,
 maxFileBytes: 5 * 1024 * 1024,
 timeoutMs: 30000,
});

const TYPE_ALIASES = Object.freeze({
 rs: 'rust', yml: 'yaml', ps1: 'ps', powershell: 'ps',
 tsx: 'ts', mts: 'ts', cts: 'ts', jsx: 'js', mjs: 'js', cjs: 'js',
});
const TYPE_RE = /^[a-z0-9_-]{1,24}$/i;
const GREP_MODES = ['content', 'files', 'count'];
const RUN = process.platform === 'win32' ? { windowsHide: true } : { detached: true };
const POSIX_CASE_FOLD = process.platform !== 'linux';

const PROTECTED_DIRS = ['.git', '.ssh', '.aws', '.gnupg', '.kube', '.docker'];
const PROTECTED_SEGMENTS = [
 ...PROTECTED_DIRS,
 '.env', '.env.*',
 '.npmrc', '.npmrc.*', '.pypirc', '.pypirc.*', '.netrc', '.netrc.*', '.git-credentials', '.git-credentials.*',
 '.htpasswd', '.htpasswd.*', '.pgpass', '.pgpass.*',
 'id_rsa', 'id_rsa.*', 'id_ed25519', 'id_ed25519.*', 'id_dsa', 'id_dsa.*', 'id_ecdsa', 'id_ecdsa.*',
 'credentials', 'credentials.*', 'secret', 'secret.*', 'secrets', 'secrets.*',
];
const PROTECTED_SUFFIXES = ['*.pem', '*.key', '*.pfx', '*.p12', '*.jks', '*.kdbx'];
// Kept in lockstep with agent-tools.js::protectedPath: .env files and secret-bearing files are always protected.
// Includes ':' as a segment boundary so Windows NTFS Alternate Data Streams (e.g. .env::$DATA, cert.pem::$DATA)
// cannot bypass protection.
const PROTECTED_PATH = /(^|[\\/])\.(git|ssh|aws|gnupg|kube|docker)([\\/]|[:]|$)|(^|[\\/])(\.env(\..+)?|\.(npmrc|pypirc|netrc|git-credentials|htpasswd|pgpass)|id_rsa|id_ed25519|id_dsa|id_ecdsa|credentials|secrets?)([\\/.:]|$)|\.(pem|key|pfx|p12|jks|kdbx)(:.*)?$/i;
const PROTECTED_SEG = /^(?:\.(?:git|ssh|aws|gnupg|kube|docker)|\.env(?:\..+)?|\.(?:npmrc|pypirc|netrc|git-credentials|htpasswd|pgpass)(?:\.|$)|(?:id_rsa|id_ed25519|id_dsa|id_ecdsa|credentials|secrets?)(?:\.|$)|.+\.(?:pem|key|pfx|p12|jks|kdbx))$/i;

function cleanProtectedSegment(part) {
 let s = String(part || '');
 if (!s || s === '.' || s === '..' || /^[a-zA-Z]:$/.test(s)) return '';
 if (/^[a-zA-Z]:/.test(s)) s = s.slice(2);
 const colon = s.indexOf(':');
 if (colon !== -1) s = s.slice(0, colon);
 return s.replace(/[. ]+$/, '');
}

function isProtectedPath(full) {
 const text = String(full || '');
 if (!text) return false;
 if (PROTECTED_PATH.test(text)) return true;
 for (const part of text.split(/[\\/]/)) {
  if (!part) continue;
  const cleaned = cleanProtectedSegment(part);
  if (cleaned && PROTECTED_SEG.test(cleaned)) return true;
 }
 return false;
}

const NOTE_INCOMPLETE = '(Incomplete result: some unreadable files were skipped.)';
const NOTE_TIMEOUT = '(Search timed out after 30 s; results may be incomplete.)';
const NOTE_CANCELLED = '(Search cancelled.)';
const yieldEventLoop = () => new Promise(resolve => {
 if (typeof setImmediate === 'function') setImmediate(resolve);
 else setTimeout(resolve, 0);
});
const MAX_FILE_LABEL = DEFAULTS.maxFileBytes % (1024 * 1024) === 0
 ? `${DEFAULTS.maxFileBytes / (1024 * 1024)} MiB`
 : `${DEFAULTS.maxFileBytes} bytes`;
const SCOPE_NOTE = `(Search scope: files up to ${MAX_FILE_LABEL}. Larger files are excluded.)`;

const IS_WIN = process.platform === 'win32';
const posix = value => (IS_WIN ? String(value || '').replace(/\\/g, '/') : String(value || ''));
const formatDisplayPath = value => (/[\r\n]/.test(String(value || '')) ? JSON.stringify(String(value)) : String(value || ''));
const byteLen = text => Buffer.byteLength(String(text ?? ''), 'utf8');
const hasNullByte = value => typeof value === 'string' && value.includes('\0');
const relPosix = (from, to) => posix(path.relative(from, to));

function clipSafe(text, maxChars = DEFAULTS.maxLineChars) {
 const clean = String(text ?? '').replace(/\r?\n$/, '');
 if (clean.length <= maxChars) return clean;
 let end = Math.max(0, maxChars - 1);
 if (end > 0 && clean.charCodeAt(end - 1) >= 0xd800 && clean.charCodeAt(end - 1) <= 0xdbff) end -= 1;
 return `${clean.slice(0, end)}…`;
}

function fitUtf8(text, maxBytes) {
 const str = String(text ?? '');
 if (byteLen(str) <= maxBytes) return str;
 const target = Math.max(0, maxBytes - 3);
 let lo = 0, hi = str.length;
 while (lo < hi) {
  const mid = (lo + hi + 1) >> 1;
  if (byteLen(str.slice(0, mid)) <= target) lo = mid;
  else hi = mid - 1;
 }
 if (lo > 0 && str.charCodeAt(lo - 1) >= 0xd800 && str.charCodeAt(lo - 1) <= 0xdbff) lo -= 1;
 return `${str.slice(0, lo)}…`;
}

const MAX_BRACE_EXPANSIONS = 64;

function expandBraces(src, depth = 0) {
 if (depth > 4) return null;
 let results = [''];
 for (let i = 0; i < src.length; i++) {
  const ch = src[i];
  if (ch === '{') {
   let level = 1, start = i + 1, j = i + 1;
   const parts = [];
   while (j < src.length && level > 0) {
    if (src[j] === '{') level += 1;
    else if (src[j] === '}') {
     level -= 1;
     if (level === 0) parts.push(src.slice(start, j));
    } else if (src[j] === ',' && level === 1) {
     parts.push(src.slice(start, j));
     start = j + 1;
    }
    j += 1;
   }
   if (level !== 0) return null;
   const expanded = [];
   for (const part of parts) {
    const sub = expandBraces(part, depth + 1);
    if (!sub) return null;
    for (const s of sub) {
     expanded.push(s);
     if (expanded.length > MAX_BRACE_EXPANSIONS) return null;
    }
   }
   const next = [];
   for (const prefix of results) {
    for (const suffix of expanded) {
     next.push(prefix + suffix);
     if (next.length > MAX_BRACE_EXPANSIONS) return null;
    }
   }
   results = next;
   i = j - 1;
  } else if (ch === '}') {
   return null;
  } else {
   for (let k = 0; k < results.length; k++) results[k] += ch;
  }
 }
 return results;
}

function compileCharClass(inner, fold) {
 if (!inner) return null;
 let negate = false, pos = 0;
 if (inner[0] === '!' || inner[0] === '^') { negate = true; pos = 1; }
 if (pos >= inner.length) return null;
 const chars = new Set();
 const ranges = [];
 while (pos < inner.length) {
  let c = inner[pos];
  if (c === '\\' && pos + 1 < inner.length) { pos += 1; c = inner[pos]; }
  const start = fold ? c.toLowerCase() : c;
  if (pos + 2 < inner.length && inner[pos + 1] === '-') {
   pos += 2;
   let endCh = inner[pos];
   if (endCh === '\\' && pos + 1 < inner.length) { pos += 1; endCh = inner[pos]; }
   const end = fold ? endCh.toLowerCase() : endCh;
   if (start <= end) ranges.push([start.charCodeAt(0), end.charCodeAt(0)]);
  } else {
   chars.add(start);
  }
  pos += 1;
 }
 return ch => {
  if (ch === '/') return false;
  let hit = chars.has(ch);
  if (!hit && ranges.length) {
   const code = ch.charCodeAt(0);
   for (const [lo, hi] of ranges) if (code >= lo && code <= hi) { hit = true; break; }
  }
  return negate ? !hit : hit;
 };
}

function tokenizeGlobBranch(branch, fold) {
 const tokens = [];
 for (let i = 0; i < branch.length; i++) {
  const ch = branch[i];
  if (ch === '*') {
   if (branch[i + 1] === '*') {
    if (branch[i + 2] === '/') { tokens.push({ kind: 'globstarSlash' }); i += 2; }
    else { tokens.push({ kind: 'globstar' }); i += 1; }
   } else {
    tokens.push({ kind: 'star' });
   }
  } else if (ch === '?') {
   tokens.push({ kind: 'any' });
  } else if (ch === '[') {
   const close = branch.indexOf(']', i + 1);
   if (close === -1) return null;
   const test = compileCharClass(branch.slice(i + 1, close), fold);
   if (!test) return null;
   tokens.push({ kind: 'class', test });
   i = close;
  } else {
   tokens.push({ kind: 'lit', ch: fold ? ch.toLowerCase() : ch });
  }
 }
 return tokens;
}

// Thompson NFA simulation: guaranteed O(str.length * tokens.length) with zero catastrophic backtracking (no ReDoS).
function matchGlobTokens(tokens, str) {
 const m = tokens.length;
 // State encoding: 0..m = before token t (m = accept); m+1..2m = inside globstarSlash consuming prefix for token t-(m+1).
 const stateCount = 2 * m + 1;
 let curr = new Uint8Array(stateCount);
 let next = new Uint8Array(stateCount);
 const addEpsilon = (set, start) => {
  const stack = [start];
  while (stack.length) {
   const s = stack.pop();
   if (set[s]) continue;
   set[s] = 1;
   if (s < m) {
    const k = tokens[s].kind;
    if (k === 'star' || k === 'globstar' || k === 'globstarSlash') stack.push(s + 1);
   }
  }
 };
 addEpsilon(curr, 0);
 for (let i = 0; i < str.length; i++) {
  const ch = str[i];
  next.fill(0);
  let anyActive = false;
  for (let s = 0; s < stateCount; s++) {
   if (!curr[s]) continue;
   if (s > m) {
    const t = s - (m + 1);
    next[s] = 1;
    anyActive = true;
    if (ch === '/') addEpsilon(next, t + 1);
    continue;
   }
   if (s === m) continue;
   const tok = tokens[s];
   if (tok.kind === 'star') {
    if (ch !== '/') { addEpsilon(next, s); anyActive = true; }
   } else if (tok.kind === 'globstar') {
    addEpsilon(next, s);
    anyActive = true;
   } else if (tok.kind === 'globstarSlash') {
    next[m + 1 + s] = 1;
    anyActive = true;
    if (ch === '/') addEpsilon(next, s + 1);
   } else if (tok.kind === 'any') {
    if (ch !== '/') { addEpsilon(next, s + 1); anyActive = true; }
   } else if (tok.kind === 'class') {
    if (tok.test(ch)) { addEpsilon(next, s + 1); anyActive = true; }
   } else if (tok.ch === ch) {
    addEpsilon(next, s + 1);
    anyActive = true;
   }
  }
  if (!anyActive) return false;
  const tmp = curr; curr = next; next = tmp;
 }
 return curr[m] === 1;
}

function globToRegex(pattern, { caseFold = POSIX_CASE_FOLD } = {}) {
 const trimmed = posix(String(pattern || '').trim());
 if (!trimmed || trimmed.length > 512) return null;
 const hasRootPrefix = trimmed.startsWith('/') || trimmed.startsWith('./');
 const raw = trimmed.replace(/^(?:\.\/|\/)+/, '');
 if (!raw) return null;
 const anchored = hasRootPrefix || raw.includes('/');
 const collapsed = raw.replace(/\*{3,}/g, '**').replace(/(?:\*\*\/){2,}/g, '**/');
 const branches = expandBraces(collapsed);
 if (!branches) return null;
 const fold = !!caseFold;
 const compiled = [];
 for (const branch of branches) {
  const tokens = tokenizeGlobBranch(branch.replace(/\*{3,}/g, '**').replace(/(?:\*\*\/){2,}/g, '**/'), fold);
  if (!tokens) return null;
  compiled.push(tokens);
 }
 return rel => {
  const candidate = anchored ? posix(rel) : path.posix.basename(posix(rel));
  const value = fold ? candidate.toLowerCase() : candidate;
  for (const tokens of compiled) if (matchGlobTokens(tokens, value)) return true;
  return false;
 };
}

function keyOf(ctx, value) {
 if (typeof ctx?.pathKey === 'function') return ctx.pathKey(value);
 const resolved = path.resolve(String(value || ''));
 return POSIX_CASE_FOLD ? resolved.toLowerCase() : resolved;
}

function inside(ctx, file, root) {
 if (!file || !root) return false;
 const f = keyOf(ctx, file), r = keyOf(ctx, root);
 if (typeof ctx?.within === 'function') return ctx.within(f, r);
 const rel = path.relative(r, f);
 if (!rel) return true;
 if (path.isAbsolute(rel)) return false;
 return rel.split(path.sep)[0] !== '..';
}

function pathForms(value, ctx) {
 const forms = [path.resolve(String(value || ''))];
 if (typeof ctx?.physical === 'function') {
  const real = ctx.physical(forms[0]);
  if (real && keyOf(ctx, real) !== keyOf(ctx, forms[0])) forms.push(real);
 }
 return forms;
}

function insideFold(file, root) {
 if (!file || !root) return false;
 const f = path.resolve(String(file)).toLowerCase();
 const r = path.resolve(String(root)).toLowerCase();
 const rel = path.relative(r, f);
 if (!rel) return true;
 if (path.isAbsolute(rel)) return false;
 return rel.split(path.sep)[0] !== '..';
}

const foldSegment = name => (POSIX_CASE_FOLD ? String(name || '').toLowerCase() : String(name || ''));

function isProtectedTarget(targetPath, cwd, ctx) {
 if (!targetPath) return false;
 const check = (target, base) => {
  if (base && inside(ctx, target, base)) {
   const rel = relPosix(base, target);
   return !!rel && isProtectedPath(rel);
  }
  return isProtectedPath(target);
 };
 if (check(targetPath, cwd)) return true;
 if (typeof ctx?.physical === 'function') {
  try {
   const realTarget = ctx.physical(targetPath);
   if (realTarget && keyOf(ctx, realTarget) !== keyOf(ctx, targetPath)) {
    const realBase = cwd ? ctx.physical(cwd) : '';
    if (check(realTarget, realBase)) return true;
   }
  } catch { return true; }
 }
 return false;
}

function withinScope(file, scope, ctx) {
 if (!scope) return true;
 if (scope.denyAll) return false;
 let forms;
 try { forms = pathForms(file, ctx); } catch { return false; }
 const hit = (roots, fold = false) => {
  for (const root of roots || []) {
   if (root && forms.some(form => (fold ? insideFold(form, root) : inside(ctx, form, root)))) return true;
  }
  return false;
 };
 if (hit([scope.privateRoot, scope.privateRootReal])) return false;
 // Match rules.js::inFolder case-insensitively on all platforms.
 if (hit(scope.denyFolders, true) || hit(scope.denyFoldersReal, true)) return false;
 for (const chatsRoot of [scope.chatsRoot, scope.chatsRootReal]) {
  if (!chatsRoot) continue;
  for (const form of forms) {
   if (!inside(ctx, form, chatsRoot)) continue;
   const rel = path.relative(path.resolve(chatsRoot), form);
   const first = rel.split(path.sep)[0];
   if (!rel || !scope.ownChat || foldSegment(first) !== foldSegment(scope.ownChat)) return false;
  }
 }
 return true;
}

function isHeavyRel(rel, ctx) {
 const heavy = ctx?.HEAVY;
 if (!heavy || !rel) return false;
 const parts = posix(rel).split('/');
 for (let i = 0; i < parts.length - 1; i += 1) {
  if (heavy.has(POSIX_CASE_FOLD ? parts[i].toLowerCase() : parts[i])) return true;
 }
 return false;
}

function isAllowedFile(abs, relTarget, ctx) {
 if (!withinScope(abs, ctx.scope, ctx)) return false;
 if (isProtectedPath(`/${posix(relTarget)}`)) return false;
 if (isHeavyRel(relTarget, ctx)) return false;
 return true;
}

// Relative path inside targetDir using path segments (safe for names like "..foo", unlike startsWith("..")).
function relativeInside(targetDir, folder) {
 if (!targetDir || !folder) return null;
 const rel = path.relative(path.resolve(targetDir), path.resolve(folder));
 if (!rel) return '';
 if (path.isAbsolute(rel)) return null;
 const parts = rel.split(path.sep);
 if (parts[0] === '..') return null;
 return parts.join('/');
}

function systemExcludeGlobs(targetDir, ctx) {
 const globs = [];
 const globFlag = POSIX_CASE_FOLD ? '--iglob' : '--glob';
 const scope = ctx.scope || {};
 const roots = pathForms(targetDir, ctx);
 const escapeGlob = s => s.replace(/([*?[\]{}])/g, '[$1]');
 // rg sees paths relative to its working directory, including when that directory is a junction.
 const relativeRoots = folders => {
  const paths = new Map();
  for (const folder of folders) for (const root of roots) {
   const rel = relativeInside(root, folder);
   if (!rel) continue;
   const key = POSIX_CASE_FOLD ? rel.toLowerCase() : rel;
   if (!paths.has(key)) paths.set(key, { rel, escaped: '/' + escapeGlob(rel) });
  }
  return [...paths.values()];
 };
 const excludeTree = (flag, pattern) => globs.push(flag, '!' + pattern, flag, '!' + pattern + '/**');
 // Never emit positive globs here: any positive --glob/--iglob switches rg to whitelist-only mode
 // and hides every other file in targetDir (while also overriding .gitignore/--hidden).
 const ownChat = scope.ownChat ? foldSegment(scope.ownChat) : '';
 for (const { rel, escaped: chat } of relativeRoots([scope.chatsRoot, scope.chatsRootReal])) {
  if (!ownChat) {
   excludeTree(globFlag, chat);
   continue;
  }
  try {
   for (const entry of fs.readdirSync(path.resolve(targetDir, rel), { withFileTypes: true })) {
    if (foldSegment(entry.name) === ownChat) continue;
    excludeTree(globFlag, chat + '/' + escapeGlob(entry.name));
   }
  } catch (error) {
   if (error?.code !== 'ENOENT') excludeTree(globFlag, chat);
  }
 }
 for (const { escaped: folder } of relativeRoots([scope.privateRoot, scope.privateRootReal])) excludeTree(globFlag, folder);
 for (const { escaped: folder } of relativeRoots([...(scope.denyFolders || []), ...(scope.denyFoldersReal || [])])) excludeTree('--iglob', folder);
 for (const dir of ctx.HEAVY || []) globs.push(globFlag, '!**/' + dir + '/**');
 for (const seg of PROTECTED_SEGMENTS) excludeTree('--iglob', '**/' + seg);
 for (const suffix of PROTECTED_SUFFIXES) globs.push('--iglob', '!**/' + suffix);
 return globs;
}

let cachedRg;
function probeRipgrep(exe) {
 if (!exe) return false;
 try {
  const res = spawnSync(exe, ['--version'], { ...RUN, timeout: 2000, stdio: 'ignore' });
  return res.status === 0;
 } catch { return false; }
}

async function findRipgrep(options = {}) {
 if (options.reset) cachedRg = undefined;
 const env = options.env || process.env;
 const exists = options.existsSync || fs.existsSync;
 const probe = options.runProbe || probeRipgrep;
 if (!options.env && !options.existsSync && !options.runProbe && cachedRg !== undefined) return cachedRg;
 const binName = process.platform === 'win32' ? 'rg.exe' : 'rg';
 const candidates = [];
 if (env.RIPGREP_PATH) candidates.push(path.resolve(env.RIPGREP_PATH));
 if (process.resourcesPath) candidates.push(path.resolve(process.resourcesPath, 'bin', binName));
 candidates.push(path.resolve(__dirname, 'bin', binName));
 for (const candidate of candidates) {
  if (candidate && exists(candidate) && probe(candidate)) {
   if (!options.env && !options.existsSync && !options.runProbe) cachedRg = candidate;
   return candidate;
  }
 }
 const locator = process.platform === 'win32' ? 'where.exe' : 'which';
 try {
  const found = spawnSync(locator, ['rg'], { ...RUN, env, timeout: 2000, encoding: 'utf8' });
  if (found.status === 0 && found.stdout) {
   for (const line of found.stdout.split(/\r?\n/)) {
    const trimmed = line.trim();
    const resolved = trimmed ? path.resolve(trimmed) : '';
    if (resolved && exists(resolved) && probe(resolved)) {
     if (!options.env && !options.existsSync && !options.runProbe) cachedRg = resolved;
     return resolved;
    }
   }
  }
 } catch {}
 return null;
}

function byteOffsetToCharIndex(str, byteOffset) {
 if (!Number.isFinite(byteOffset) || byteOffset <= 0) return 0;
 const buf = Buffer.from(str, 'utf8');
 if (byteOffset >= buf.length) return str.length;
 let pos = Math.floor(byteOffset);
 while (pos > 0 && (buf[pos] & 0xc0) === 0x80) pos -= 1;
 return buf.subarray(0, pos).toString('utf8').length;
}

function sliceAroundMatch(clean, matchStart, matchEnd, maxChars) {
 if (clean.length <= maxChars) return { text: clean, matchStart, matchEnd };
 if (!Number.isFinite(matchStart) || matchStart < 0) {
  const clipped = clipSafe(clean, maxChars);
  return { text: clipped, matchStart: -1, matchEnd: -1 };
 }
 const safeStart = Math.max(0, Math.min(clean.length, matchStart));
 const safeEnd = Number.isFinite(matchEnd) && matchEnd >= safeStart ? Math.min(clean.length, matchEnd) : safeStart;
 if (safeEnd <= maxChars - 1) {
  return { text: clipSafe(clean, maxChars), matchStart: safeStart, matchEnd: safeEnd };
 }
 const innerMax = Math.max(1, maxChars - 2);
 const matchLen = Math.max(1, safeEnd - safeStart);
 let winStart, winEnd;
 if (matchLen >= innerMax) {
  winStart = safeStart;
  winEnd = Math.min(clean.length, safeStart + innerMax);
 } else {
  const pad = Math.floor((innerMax - matchLen) / 2);
  winStart = Math.max(0, safeStart - pad);
  winEnd = Math.min(clean.length, winStart + innerMax);
  if (winEnd === clean.length) winStart = Math.max(0, winEnd - innerMax);
 }
 if (winStart > 0 && clean.charCodeAt(winStart) >= 0xdc00 && clean.charCodeAt(winStart) <= 0xdfff) winStart += 1;
 if (winEnd < clean.length && winEnd > winStart && clean.charCodeAt(winEnd - 1) >= 0xd800 && clean.charCodeAt(winEnd - 1) <= 0xdbff) winEnd -= 1;
 const lead = winStart > 0 ? '…' : '';
 const trail = winEnd < clean.length ? '…' : '';
 const shift = lead.length - winStart;
 return {
  text: `${lead}${clean.slice(winStart, winEnd)}${trail}`,
  matchStart: Math.max(lead.length, safeStart + shift),
  matchEnd: Math.min(lead.length + (winEnd - winStart), safeEnd + shift),
 };
}

function clipAroundMatch(text, startByte, endByte, maxChars = DEFAULTS.maxLineChars) {
 const clean = String(text ?? '').replace(/\r?\n$/, '');
 const hasOffset = Number.isFinite(startByte) && startByte >= 0;
 const startChar = hasOffset ? byteOffsetToCharIndex(clean, startByte) : -1;
 const endChar = hasOffset && Number.isFinite(endByte) && endByte >= startByte ? byteOffsetToCharIndex(clean, endByte) : startChar;
 return sliceAroundMatch(clean, startChar, endChar, maxChars);
}

function fitLineAroundMatch(prefix, text, matchStart, matchEnd, maxBytes) {
 const full = `${prefix}${text}`;
 if (byteLen(full) <= maxBytes) return full;
 const avail = maxBytes - byteLen(prefix);
 if (avail < 16 || !Number.isFinite(matchStart) || matchStart < 0) return fitUtf8(full, maxBytes);
 let lo = 1, hi = text.length;
 let best = fitUtf8(text, avail);
 while (lo <= hi) {
  const mid = (lo + hi) >> 1;
  const candidate = sliceAroundMatch(text, matchStart, matchEnd, mid).text;
  if (byteLen(candidate) <= avail) { best = candidate; lo = mid + 1; }
  else hi = mid - 1;
 }
 return `${prefix}${best}`;
}

function parseRgJsonLine(line) {
 if (!line || line[0] !== '{') return null;
 let parsed;
 try { parsed = JSON.parse(line); } catch { return null; }
 if (!parsed || (parsed.type !== 'match' && parsed.type !== 'context')) return null;
 const file = parsed.data?.path?.text;
 if (typeof file !== 'string' && typeof parsed.data?.path?.bytes === 'string') return { type: 'unreadablePath' };
 const lineNumber = parsed.data?.line_number;
 const hasText = typeof parsed.data?.lines?.text === 'string';
 const rawText = hasText ? parsed.data.lines.text : (parsed.data?.lines?.bytes ? '[non-UTF-8 line]' : '');
 if (typeof file !== 'string' || !Number.isFinite(lineNumber)) return null;
 if (parsed.type === 'match' && hasText && Array.isArray(parsed.data?.submatches) && parsed.data.submatches.length) {
  const sub = parsed.data.submatches[0];
  const clipped = clipAroundMatch(rawText, sub?.start, sub?.end);
  return { type: parsed.type, path: posix(file), line: lineNumber, text: clipped.text, matchStart: clipped.matchStart, matchEnd: clipped.matchEnd };
 }
 return { type: parsed.type, path: posix(file), line: lineNumber, text: clipSafe(rawText), matchStart: -1, matchEnd: -1 };
}

const typeListCache = new Map();
function rgTypePatterns(exe, type) {
 if (!exe || !type) return null;
 let map = typeListCache.get(exe);
 if (!map) {
  map = new Map();
  try {
   const res = spawnSync(exe, ['--no-config', '--type-list'], { ...RUN, timeout: 2000, encoding: 'utf8' });
   if (res.status === 0 && res.stdout) {
    for (const line of res.stdout.split(/\r?\n/)) {
     const sep = line.indexOf(':');
     if (sep <= 0) continue;
     const name = line.slice(0, sep).trim().toLowerCase();
     const globs = line.slice(sep + 1).split(',').map(s => s.trim()).filter(Boolean);
     if (name && globs.length) map.set(name, globs);
    }
   }
  } catch {}
  if (map.size) typeListCache.set(exe, map);
 }
 return map.get(String(type).toLowerCase()) || null;
}

function buildRgGrepArgs(norm, ctx, positional) {
 const args = ['--no-config', '--no-messages', '--with-filename', '--hidden'];
 // Multiline rg may need a contiguous view of the entire file.
 if (norm.multiline) args.push('--max-filesize', String(DEFAULTS.maxFileBytes));
 else if (ctx.targetFile) args.push('--no-mmap');
 if (norm.output_mode === 'content') {
  args.push('--json');
  if (norm.context > 0) args.push('-C', String(norm.context));
 } else if (norm.output_mode === 'files') {
  args.push('--files-with-matches', '--null');
 } else {
  args.push('--count', '--null');
 }
 if (norm.literal) args.push('-F');
 if (!norm.case_sensitive) args.push('-i');
 if (norm.multiline) args.push('-U', '--multiline-dotall');
 if (norm.type && !ctx.targetFile) args.push('--type', norm.type);
 // Never pass user include as positive --glob (in rg positive --glob overrides .gitignore and --type).
 args.push(...systemExcludeGlobs(ctx.targetDir, ctx));
 args.push('--regexp', norm.pattern, '--', positional);
 return args;
}

function buildRgGlobArgs(norm, ctx) {
 const args = ['--no-config', '--no-messages', '--files', '--null'];
 if (norm.hidden) args.push('--hidden');
 if (norm.no_ignore) args.push('--no-ignore');
 // Never pass user pattern as positive --glob (in rg positive --glob overrides .gitignore and --hidden).
 args.push(...systemExcludeGlobs(ctx.targetDir, ctx));
 args.push('--', '.');
 return args;
}

function normalizeGrep(params = {}) {
 if (hasNullByte(params.pattern) || hasNullByte(params.path) || hasNullByte(params.include) || hasNullByte(params.type)) {
  return { error: 'Invalid null byte in search parameter.' };
 }
 if (params.offset !== undefined && Number(params.offset) > 0) {
  return { error: 'Pagination with offset is not supported. Narrow path, include, or pattern instead.' };
 }
 const pattern = typeof params.pattern === 'string' ? params.pattern : '';
 if (!pattern) return { error: 'pattern is required.' };
 const mode = params.output_mode === undefined ? 'content' : String(params.output_mode);
 if (!GREP_MODES.includes(mode)) return { error: `output_mode must be one of: ${GREP_MODES.join(', ')}.` };
 let type = '';
 if (params.type !== undefined && params.type !== '') {
  const rawType = String(params.type).trim().toLowerCase();
  if (!TYPE_RE.test(rawType)) return { error: `Invalid file type: ${params.type}` };
  type = TYPE_ALIASES[rawType] || rawType;
 }
 const rawLimit = (params.limit === undefined || params.limit === null || params.limit === '') ? DEFAULTS.grepLimit : Number(params.limit);
 const limit = Math.max(1, Math.min(DEFAULTS.grepMaxLimit, Number.isFinite(rawLimit) ? Math.floor(rawLimit) : DEFAULTS.grepLimit));
 const rawContext = (params.context === undefined || params.context === null || params.context === '') ? 0 : Number(params.context);
 const context = Math.max(0, Math.min(DEFAULTS.maxContext, Number.isFinite(rawContext) ? Math.floor(rawContext) : 0));
 return {
  pattern,
  include: typeof params.include === 'string' && params.include.trim() ? params.include.trim() : '',
  type,
  literal: params.literal === true,
  case_sensitive: params.case_sensitive !== false,
  multiline: params.multiline === true,
  output_mode: mode,
  context: mode === 'content' ? context : 0,
  limit,
 };
}

function normalizeGlob(params = {}) {
 if (hasNullByte(params.pattern) || hasNullByte(params.path)) {
  return { error: 'Invalid null byte in search parameter.' };
 }
 if (params.offset !== undefined && Number(params.offset) > 0) {
  return { error: 'Pagination with offset is not supported. Narrow path or pattern instead.' };
 }
 const pattern = typeof params.pattern === 'string' ? params.pattern.trim() : '';
 if (!pattern) return { error: 'pattern is required.' };
 const rawLimit = (params.limit === undefined || params.limit === null || params.limit === '') ? DEFAULTS.globLimit : Number(params.limit);
 const limit = Math.max(1, Math.min(DEFAULTS.globMaxLimit, Number.isFinite(rawLimit) ? Math.floor(rawLimit) : DEFAULTS.globLimit));
 return { pattern, hidden: params.hidden === true, no_ignore: params.no_ignore === true, limit };
}

function killChild(child, ctx) {
 if (!child) return;
 if (typeof ctx?.kill === 'function') { try { ctx.kill(child); return; } catch {} }
 try { child.kill('SIGKILL'); } catch {}
}

function runRg(exe, argv, ctx, delimiter, onChunk) {
 return new Promise(resolve => {
  if (ctx.signal?.aborted) { resolve({ code: null, stderr: '', cancelled: true, timedOut: false, stopped: false }); return; }
  const child = spawn(exe, argv, { cwd: ctx.targetDir, env: ctx.env || process.env, shell: false, stdio: ['ignore', 'pipe', 'pipe'], ...RUN });
  let stderr = '', settled = false, cancelled = false, timedOut = false, stopped = false;
  const maxRecord = ctx.maxRecordBytes ?? DEFAULTS.maxRecordBytes;
  const maxRaw = ctx.maxRawBytes ?? DEFAULTS.maxRawBytes;
  const parts = [];
  let raw = 0, size = 0, budget = false;
  const finish = result => {
   if (settled) return;
   settled = true;
   clearTimeout(timer);
   if (ctx.signal) ctx.signal.removeEventListener('abort', onAbort);
   resolve(result);
  };
  const stop = () => { stopped = true; killChild(child, ctx); };
  const onAbort = () => { cancelled = true; killChild(child, ctx); };
  if (ctx.signal) ctx.signal.addEventListener('abort', onAbort, { once: true });
  const timeoutMs = Math.max(1, Number(ctx.timeoutMs) || DEFAULTS.timeoutMs);
  const timer = setTimeout(() => { timedOut = true; killChild(child, ctx); }, timeoutMs);
  const deadline = performance.now() + timeoutMs;
  const countMode = delimiter === 'count';
  let countPhase = 0, pendingPath = null;
  const emit = () => {
   const bytes = parts.length === 1 ? parts[0] : Buffer.concat(parts, size);
   parts.length = size = 0;
   if (countMode) {
    if (countPhase === 0) {
     pendingPath = bytes.toString('utf8');
     countPhase = 1;
     return;
    }
    const end = bytes.at(-1) === 13 ? bytes.length - 1 : bytes.length;
    const filePath = pendingPath;
    pendingPath = null;
    countPhase = 0;
    return onChunk({ path: filePath, count: bytes.toString('utf8', 0, end) }, stop);
   }
   const end = delimiter === '\n' && bytes.at(-1) === 13 ? bytes.length - 1 : bytes.length;
   return onChunk(bytes.toString('utf8', 0, end), stop);
  };
  child.stderr.setEncoding('utf8');
  child.stdout.on('data', chunk => {
   if (stopped || cancelled || timedOut) return;
   const data = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
   for (let start = 0; start < data.length;) {
    if (stopped || cancelled || timedOut) return;
    if (performance.now() >= deadline) { timedOut = true; stop(); return; }
    const sep = countMode ? (countPhase === 0 ? 0 : 10) : delimiter;
    const index = data.indexOf(sep, start);
    const end = index === -1 ? data.length : index;
    size += end - start;
    raw += end - start + Number(index !== -1);
    if (size > maxRecord || raw > maxRaw) { budget = true; stop(); return; }
    parts.push(data.subarray(start, end));
    if (index === -1 || emit() === false) return;
    start = end + 1;
   }
  });
  child.stderr.on('data', chunk => { if (stderr.length < 4096) stderr += chunk; });
  child.on('error', error => finish({ code: null, error, stderr, cancelled, timedOut, stopped }));
  child.on('close', code => {
   if (!stopped && !cancelled && !timedOut && size && (!countMode || countPhase === 1)) {
    if (performance.now() >= deadline) timedOut = true;
    else emit();
   }
   finish({ code, stderr, cancelled, timedOut, stopped, budget });
  });
 });
}

function buildOutcome({ text, shown, hasMore, cancelled, timedOut, incomplete, truncated, itemsTotal, budget }) {
 const complete = !hasMore && !truncated && !cancelled && !timedOut && !incomplete;
 const status = cancelled ? 'cancelled' : (hasMore || truncated || timedOut || incomplete) ? 'partial' : 'ok';
 const reason = cancelled ? 'cancelled' : timedOut ? 'timeout' : budget ? 'output_budget' : (hasMore || truncated) ? 'limit' : incomplete ? 'incomplete' : '';
 return {
  text,
  status,
  reason,
  shown,
  hasMore,
  total: complete ? itemsTotal : null,
  empty: shown === 0 && !cancelled && !timedOut && !incomplete,
  cancelled,
  timedOut,
  incomplete,
  truncated: truncated || hasMore,
 };
}

function incompleteNote(state, norm) {
 if (!state.budget) return NOTE_INCOMPLETE;
 return norm.output_mode === 'content'
  ? '(Incomplete result: raw search output limit reached. Try files mode or narrow the path.)'
  : '(Incomplete result: raw search output limit reached. Narrow the path.)';
}

function formatGrep(items, norm, state, maxBytes) {
 const { cancelled, timedOut, incomplete } = state;
 let hasMore = state.hasMore;
 if (!items.length) {
  const notes = [];
  if (cancelled) notes.push(NOTE_CANCELLED);
  else if (timedOut) notes.push(NOTE_TIMEOUT);
  else if (incomplete) notes.push(incompleteNote(state, norm));
  const text = notes.length ? notes.join('\n') : state.folder ? `(no matches)\n${SCOPE_NOTE}` : '(no matches)';
  return buildOutcome({ budget: state.budget, text, shown: 0, hasMore: false, cancelled, timedOut, incomplete, truncated: false, itemsTotal: 0 });
 }
 const footerReserve = 220;
 const chunks = [];
 let usedBytes = 48, shown = 0, lastFile = '', truncated = false;
 for (const item of items) {
  const displayPath = formatDisplayPath(item.path);
  let block = '';
  if (norm.output_mode === 'files') {
   block = `${shown ? '\n' : ''}${displayPath}`;
  } else if (norm.output_mode === 'count') {
   block = `${shown ? '\n' : ''}${displayPath}: ${item.count}`;
  } else {
   const lines = [];
   if (item.path !== lastFile) lines.push(`${shown ? '\n' : ''}${displayPath}`);
   for (const ctxLine of item.before || []) lines.push(`  ${ctxLine.line}- ${ctxLine.text}`);
   lines.push(`  Line ${item.line}: ${item.text}`);
   for (const ctxLine of item.after || []) lines.push(`  ${ctxLine.line}- ${ctxLine.text}`);
   block = (shown && item.path === lastFile ? '\n' : '') + lines.join('\n');
  }
  const cost = byteLen(block);
  if (usedBytes + cost + footerReserve > maxBytes) {
   if (shown === 0) {
    const avail = Math.max(64, maxBytes - usedBytes - footerReserve);
    if (norm.output_mode === 'content') {
     const headerLine = `${displayPath}\n`;
     const matchPrefix = `  Line ${item.line}: `;
     const headerCost = byteLen(headerLine);
     if (headerCost + 24 < avail) {
      chunks.push(headerLine + fitLineAroundMatch(matchPrefix, item.text, item.matchStart, item.matchEnd, avail - headerCost));
     } else {
      chunks.push(fitUtf8(headerLine + matchPrefix + item.text, avail));
     }
    } else {
     chunks.push(fitUtf8(block, avail));
    }
    shown = 1;
    truncated = true;
    if (items.length > 1) hasMore = true;
   } else {
    truncated = true;
    hasMore = true;
   }
   break;
  }
  chunks.push(block);
  usedBytes += cost;
  shown += 1;
  lastFile = item.path;
 }
 const header = norm.output_mode === 'files'
  ? `Found ${shown}${hasMore ? '+' : ''} files`
  : norm.output_mode === 'count'
   ? `Found matches in ${shown}${hasMore ? '+' : ''} files`
   : `Found ${shown}${hasMore ? '+' : ''} matches`;
 const notes = [];
 if (hasMore) notes.push(`(Showing first ${shown}; more matches exist. Narrow path, include, or pattern.)`);
 else if (truncated) notes.push('(Match output shortened to fit the 32 KB limit.)');
 if (cancelled) notes.push(NOTE_CANCELLED);
 if (timedOut) notes.push(NOTE_TIMEOUT);
 if (incomplete) notes.push(incompleteNote(state, norm));
 const body = chunks.join('');
 const text = `${header}\n\n${body}${notes.length ? `\n\n${notes.join('\n')}` : ''}`;
 const itemsTotal = norm.output_mode === 'count' ? items.reduce((sum, item) => sum + item.count, 0) : shown;
 return buildOutcome({ budget: state.budget, text, shown, hasMore, cancelled, timedOut, incomplete, truncated, itemsTotal });
}

function formatGlob(paths, norm, state, maxBytes) {
 const { cancelled, timedOut, incomplete } = state;
 let hasMore = state.hasMore;
 if (!paths.length) {
  const notes = [];
  if (cancelled) notes.push(NOTE_CANCELLED);
  else if (timedOut) notes.push(NOTE_TIMEOUT);
  else if (incomplete) notes.push(incompleteNote(state, norm));
  const text = notes.length ? notes.join('\n') : '(no files found)';
  return buildOutcome({ budget: state.budget, text, shown: 0, hasMore: false, cancelled, timedOut, incomplete, truncated: false, itemsTotal: 0 });
 }
 // A scan cap, a display limit and an interruption can coincide.
 const footerReserve = incomplete || timedOut || cancelled ? 272 : 180;
 const out = [];
 let usedBytes = 0, truncated = false;
 for (const rel of paths) {
  const line = `${out.length ? '\n' : ''}${formatDisplayPath(rel)}`;
  const cost = byteLen(line);
  if (usedBytes + cost + footerReserve > maxBytes) {
   if (out.length === 0) {
    out.push(fitUtf8(line, Math.max(64, maxBytes - footerReserve)));
    truncated = true;
    if (paths.length > 1) hasMore = true;
   } else {
    truncated = true;
    hasMore = true;
   }
   break;
  }
  out.push(line);
  usedBytes += cost;
 }
 const shown = out.length;
 const notes = [];
 if (hasMore) notes.push(`(Showing first ${shown}; more files exist. Narrow path or pattern.)`);
 if (state.capped) notes.push(`(Scan capped at ${state.scanCap} files; narrow path or pattern.)`);
 if (cancelled) notes.push(NOTE_CANCELLED);
 if (timedOut) notes.push(NOTE_TIMEOUT);
 if (incomplete) notes.push(incompleteNote(state, norm));
 const text = `${out.join('')}${notes.length ? `\n\n${notes.join('\n')}` : ''}`;
 return buildOutcome({ budget: state.budget, text, shown, hasMore, cancelled, timedOut, incomplete, truncated, itemsTotal: shown });
}

async function grepFiles(params = {}, ctx = {}) {
 const norm = normalizeGrep(params);
 if (norm.error) return norm;
 const includeMatch = norm.include ? globToRegex(norm.include) : null;
 if (norm.include && !includeMatch) return { error: `Invalid include glob: ${norm.include}`, status: 'error', reason: 'invalid_input' };
 if (ctx.scope?.denyUnsupported) {
  return { error: 'This folder has rules that cannot be applied to a search. Check project rules or trust settings.' };
 }
 const targetDir = ctx.targetDir || ctx.cwd || process.cwd();
 const base = { ...ctx, targetDir };
 if (isProtectedTarget(base.targetFile || base.targetDir, base.cwd, base)) {
  return { error: 'Protected paths cannot be searched.', status: 'error', reason: 'protected' };
 }
 if (base.signal?.aborted) {
  return formatGrep([], norm, { hasMore: false, cancelled: true, timedOut: false, incomplete: false }, DEFAULTS.maxOutputBytes);
 }
 const exe = Object.prototype.hasOwnProperty.call(ctx, 'rgPath') ? ctx.rgPath : await findRipgrep();
 if (!exe) return { error: 'ripgrep (rg) is not available on this system.', status: 'error', reason: 'unavailable' };
 if (base.targetFile && norm.type) {
  const typePatterns = rgTypePatterns(exe, norm.type);
  if (!typePatterns) return { error: `rg: unrecognized file type: ${norm.type}`, status: 'error', reason: 'invalid_input' };
  const baseName = path.basename(base.targetFile);
  const fullTarget = posix(base.targetFile);
  // Match ripgrep's case-sensitive --type globs identically for single-file and folder searches.
  const matchesType = typePatterns.some(pat => globToRegex(pat, { caseFold: false })?.(pat.includes('/') ? fullTarget : baseName));
  if (!matchesType) {
   return formatGrep([], norm, { hasMore: false, cancelled: false, timedOut: false, incomplete: false }, Math.max(1024, Number(base.maxOutputBytes) || DEFAULTS.maxOutputBytes));
  }
 }
 const baseName = base.targetFile ? path.basename(base.targetFile) : '';
 const positional = base.targetFile ? (baseName === '-' ? './-' : baseName) : '.';
 const argv = buildRgGrepArgs(norm, base, positional);
 const items = [];
 let hasMore = false, unreadablePath = false, pendingBefore = [], pendingAfterTarget = null, pendingAfterLeft = 0;

 const toDisplayRel = rel => {
  const cleanRel = posix(rel).replace(/^\.\//, '');
  const abs = path.resolve(targetDir, cleanRel);
  if (base.targetFile && keyOf(base, abs) !== keyOf(base, base.targetFile)) return null;
  if (includeMatch && !includeMatch(cleanRel)) return null;
  if (!isAllowedFile(abs, cleanRel, base)) return null;
  return base.cwd ? relPosix(base.cwd, abs) : cleanRel;
 };

 const delimiter = norm.output_mode === 'files' ? '\0' : norm.output_mode === 'count' ? 'count' : '\n';
 const run = await runRg(exe, argv, base, delimiter, (chunk, stop) => {
  if (!chunk) return;
  if (norm.output_mode === 'files') {
   const rel = toDisplayRel(chunk);
   if (!rel) return;
   if (items.length >= norm.limit) { hasMore = true; stop(); return false; }
   items.push({ path: rel });
   return;
  }
  if (norm.output_mode === 'count') {
   const filePart = chunk.path, count = Number(chunk.count);
   if (!filePart || !Number.isFinite(count) || count <= 0) return;
   const rel = toDisplayRel(filePart);
   if (!rel) return;
   if (items.length >= norm.limit) { hasMore = true; stop(); return false; }
   items.push({ path: rel, count });
   return;
  }
  const event = parseRgJsonLine(chunk);
  if (!event) return;
  if (event.type === 'unreadablePath') { unreadablePath = true; return; }
  const rel = toDisplayRel(event.path);
  if (!rel) return;
  if (event.type === 'context') {
   if (pendingAfterTarget && pendingAfterTarget.path === rel && pendingAfterLeft > 0) {
    pendingAfterTarget.after.push({ line: event.line, text: event.text });
    pendingAfterLeft -= 1;
   } else if (norm.context > 0) {
    pendingBefore.push({ path: rel, line: event.line, text: event.text });
    if (pendingBefore.length > norm.context) pendingBefore.shift();
   }
   return;
  }
  if (items.length >= norm.limit) { hasMore = true; stop(); return false; }
  const before = pendingBefore.filter(entry => entry.path === rel).map(({ line, text }) => ({ line, text }));
  pendingBefore = [];
  const record = { path: rel, line: event.line, text: event.text, matchStart: event.matchStart, matchEnd: event.matchEnd, before, after: [] };
  items.push(record);
  pendingAfterTarget = norm.context > 0 ? record : null;
  pendingAfterLeft = norm.context;
 });

 if (run.error) return { error: `Search failed: ${run.error.message}`, status: 'error', reason: 'io' };
 if (run.code === 2 && !run.stopped && !run.cancelled && !run.timedOut && !items.length && run.stderr && /regex parse error|unrecognized file type/i.test(run.stderr)) {
  const detail = run.stderr.trim().split(/\r?\n/).map(s => s.trim()).filter(Boolean).slice(0, 3).join(' ');
  return { error: detail, status: 'error', reason: 'invalid_input' };
 }
 if (!run.stopped && !run.cancelled && !run.timedOut && run.code !== 0 && run.code !== 1 && run.code !== 2) {
  return { error: `Search process exited unexpectedly (code ${run.code ?? 'null'}).`, status: 'error', reason: 'io' };
 }
 const incomplete = !!run.budget || unreadablePath || (run.code === 2 && !run.stopped && !run.cancelled && !run.timedOut);
 const maxBytes = Math.max(1024, Number(base.maxOutputBytes) || DEFAULTS.maxOutputBytes);
 return formatGrep(items, norm, { hasMore, cancelled: run.cancelled, timedOut: run.timedOut, incomplete, budget: run.budget, folder: norm.multiline && !base.targetFile }, maxBytes);
}

async function globFiles(params = {}, ctx = {}) {
 const norm = normalizeGlob(params);
 if (norm.error) return norm;
 const patternMatch = globToRegex(norm.pattern);
 if (!patternMatch) return { error: `Invalid glob pattern: ${norm.pattern}`, status: 'error', reason: 'invalid_input' };
 if (ctx.scope?.denyUnsupported) {
  return { error: 'This folder has rules that cannot be applied to a search. Check project rules or trust settings.' };
 }
 const targetDir = ctx.targetDir || ctx.cwd || process.cwd();
 const base = { ...ctx, targetDir };
 if (isProtectedTarget(base.targetFile || base.targetDir, base.cwd, base)) {
  return { error: 'Protected paths cannot be searched.', status: 'error', reason: 'protected' };
 }
 if (base.signal?.aborted) {
  return formatGlob([], norm, { hasMore: false, cancelled: true, timedOut: false, incomplete: false }, DEFAULTS.maxOutputBytes);
 }
 const exe = Object.prototype.hasOwnProperty.call(ctx, 'rgPath') ? ctx.rgPath : await findRipgrep();
 if (!exe) return { error: 'ripgrep (rg) is not available on this system.', status: 'error', reason: 'unavailable' };
 const argv = buildRgGlobArgs(norm, base);
 const scanCap = Math.max(norm.limit, Math.floor(Number(base.globScanCap)) || DEFAULTS.globScanCap);
 const pending = [];
 let pendingHead = 0;
 const accepted = [];
 let capped = false;
 const pendingCount = () => pending.length - pendingHead;
 const dequeue = () => {
  const entry = pending[pendingHead];
  pending[pendingHead] = null;
  pendingHead += 1;
  if (pendingHead >= scanCap) {
   pending.splice(0, pendingHead);
   pendingHead = 0;
  }
  return entry;
 };
 const admit = entry => {
  if (!isAllowedFile(entry.abs, entry.cleanRel, base)) return false;
  if (accepted.length >= scanCap) { capped = true; return false; }
  accepted.push(entry);
  return true;
 };
 const byDisplay = (a, b) => (a.display < b.display ? -1 : a.display > b.display ? 1 : 0);
 const timeoutMs = Math.max(1, Number(base.timeoutMs) || DEFAULTS.timeoutMs);
 const deadline = performance.now() + timeoutMs;
 const expired = () => performance.now() >= deadline;
 const interrupted = () => base.signal?.aborted || expired();
 // If rg stalls, verify a FIFO prefix while there is still time to return partial results.
 const rescueLimit = Math.min(norm.limit + 1, scanCap);
 let timer;
 const rescue = () => {
  timer = null;
  let batch = 0;
  while (pendingCount() && accepted.length < rescueLimit && !interrupted()) {
   admit(dequeue());
   if (++batch === 32) break;
  }
  if (pendingCount() && accepted.length < rescueLimit && !interrupted()) timer = setTimeout(rescue, 0);
 };
 // Overlap sparse matches with traversal, spending at most one batch on speculative checks.
 const earlyBudget = Math.min(32, norm.limit);
 let misses = 0, earlyChecks = 0;
 const onPath = (chunk, stop) => {
  if (interrupted()) { stop(); return false; }
  if (!chunk) return;
  const cleanRel = posix(chunk).replace(/^\.\//, '');
  if (!patternMatch(cleanRel)) {
   const waiting = pendingCount();
   if (waiting && waiting <= norm.limit + 1 && earlyChecks < earlyBudget && accepted.length < norm.limit && ++misses % 32 === 0) {
    earlyChecks++;
    admit(dequeue());
    if (interrupted()) { stop(); return false; }
   }
   return;
  }
  if (pendingCount() === scanCap) {
   admit(dequeue());
   if (capped || interrupted()) { stop(); return false; }
  }
  const abs = path.resolve(targetDir, cleanRel);
  pending.push({ abs, cleanRel, display: base.cwd ? relPosix(base.cwd, abs) : cleanRel });
  if (!timer && accepted.length < rescueLimit) {
   timer = setTimeout(rescue, Math.max(0, deadline - performance.now() - Math.min(500, timeoutMs / 2)));
  }
 };
 let run;
 try {
  run = await runRg(exe, argv, base, '\0', onPath);
 } finally {
  clearTimeout(timer);
 }
 if (run.error) return { error: `Search failed: ${run.error.message}`, status: 'error', reason: 'io' };
 if (!run.stopped && !run.cancelled && !run.timedOut && run.code !== 0 && run.code !== 1 && run.code !== 2) {
  return { error: `Search process exited unexpectedly (code ${run.code ?? 'null'}).`, status: 'error', reason: 'io' };
 }
 if ((!run.stopped || run.budget) && !run.cancelled && !run.timedOut) {
  let checked = 0;
  // Preserve discovery order until even accepting every remaining path cannot exceed the cap.
  while (!capped && accepted.length + pendingCount() > scanCap && !interrupted()) {
   admit(dequeue());
   if (++checked % 32 === 0) await yieldEventLoop();
  }
  if (!capped && !interrupted()) {
   const rest = pending.slice(pendingHead).sort(byDisplay);
   let added = 0;
   for (const entry of rest) {
    if (added > norm.limit || interrupted()) break;
    if (admit(entry)) added += 1;
    if (++checked % 32 === 0) await yieldEventLoop();
   }
  }
 }
 const cancelled = run.cancelled || !!base.signal?.aborted;
 const timedOut = !cancelled && (run.timedOut || expired());
 const incomplete = !!run.budget || (run.code === 2 && !run.stopped && !cancelled && !timedOut);
 if (run.code === 2 && !run.stopped && run.stderr && !accepted.length && !cancelled && !timedOut) {
  return { error: run.stderr.trim().split(/\r?\n/)[0], status: 'error', reason: 'invalid_input' };
 }
 accepted.sort(byDisplay);
 const hasMore = capped || accepted.length > norm.limit;
 const shownList = accepted.slice(0, norm.limit).map(entry => entry.display);
 const maxBytes = Math.max(1024, Number(base.maxOutputBytes) || DEFAULTS.maxOutputBytes);
 return formatGlob(shownList, norm, { hasMore, capped, scanCap, cancelled, timedOut, incomplete, budget: run.budget }, maxBytes);
}

module.exports = {
 DEFAULTS,
 TYPE_ALIASES,
 PROTECTED_PATH,
 isProtectedPath,
 isProtectedTarget,
 globToRegex,
 withinScope,
 findRipgrep,
 parseRgJsonLine,
 clipSafe,
 buildRgGrepArgs,
 buildRgGlobArgs,
 grepFiles,
 globFiles,
};
