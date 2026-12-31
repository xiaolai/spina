/**
 * INV_NO_SILENT_SKIP cell matrix evaluator.
 * Rejects `SPINA_TOOLCHAINS_OVERRIDE` in `--mode release`, separates ABI declaration
 * status from real compiled-symbol verification (`UNPROVISIONED` until compiled manifest
 * matches `contract_sha256` & `abi_version`), and uses the shared comment-aware lexer.
 */

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { CABI_BYTES_SYMBOLS, CABI_BYTES_WASM_SIGNATURES, CELL_STATUS, CELL_STATUS_NAMES, DEFAULT_ABI_INDEX_REL, GATE_VERDICT, contractsDirRel, resolvePaths } from '../kernel/constants.mjs';
import { assertNoSymlinkEscape, checkAbiManifestFreshness, sha256File } from '../kernel/hash.mjs';
import { loadAndVerifyAbiIndex } from './abi.mjs';
import { stripComments } from '../kernel/lexer.mjs';
import { isPlainObject, readJsonSafe } from '../kernel/utils.mjs';

export function resolveCellStatus(applicable, hasReason, toolchainAvailable, checkPassed) {
  if (applicable === 0) return hasReason === 1 ? CELL_STATUS.NOT_APPLICABLE : CELL_STATUS.FAIL;
  if (applicable !== 1) return CELL_STATUS.FAIL;
  if (toolchainAvailable === 0) return CELL_STATUS.UNPROVISIONED;
  if (toolchainAvailable !== 1) return CELL_STATUS.FAIL;
  return checkPassed === 1 ? CELL_STATUS.PASS : CELL_STATUS.FAIL;
}

export function evaluateMatrixGate(mode, failCount, unprovisionedCount, missingReasonCount) {
  if (failCount > 0 || missingReasonCount > 0) return GATE_VERDICT.GATE_FAIL;
  if (unprovisionedCount > 0) {
    return mode === 1 ? GATE_VERDICT.GATE_FAIL : GATE_VERDICT.GATE_DEV_UNPROVISIONED_WARN;
  }
  return GATE_VERDICT.GATE_PASS;
}

function hasBinary(cmd) {
  try {
    execFileSync('which', [cmd], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

function isExecFile(p) {
  try { fs.accessSync(p, fs.constants.X_OK); return fs.statSync(p).isFile(); } catch { return false; }
}

function hasPkgConfig(pkg) {
  try { execFileSync('pkg-config', ['--exists', pkg], { stdio: 'ignore' }); return true; } catch { return false; }
}

function hasAndroidBuildTool(androidHome) {
  if (!androidHome) return false;
  const bt = path.join(androidHome, 'build-tools');
  try {
    return fs.readdirSync(bt).some((v) => isExecFile(path.join(bt, v, 'aapt2')));
  } catch { return false; }
}

export function probeLocalRustTargets() {
  const hasRustup = hasBinary('rustup');
  const hasRustc = hasBinary('rustc');
  if (hasRustup) {
    try {
      const out = execFileSync('rustup', ['target', 'list', '--installed'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 8000 });
      const list = out.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
      if (list.length > 0) return { ok: true, targets: list, error: null };
    } catch (err) {
      if (!hasRustc) return { ok: false, targets: [], error: `rustup target list failed: ${err.message}` };
    }
  }
  if (!hasRustc) return { ok: true, targets: [], error: null };
  const isAbsentErr = (err) => err && (err.code === 'ENOENT' || err.code === 'ENOTDIR');
  const isDirFollow = (p) => {
    try { return fs.statSync(p).isDirectory(); }
    catch (err) { if (isAbsentErr(err)) return false; throw err; }
  };
  const isFileFollow = (p) => {
    try { return fs.statSync(p).isFile(); }
    catch (err) { if (isAbsentErr(err)) return false; throw err; }
  };
  const hasStd = (libDir) => {
    let entries;
    try { entries = fs.readdirSync(libDir); }
    catch (err) { if (isAbsentErr(err)) return false; throw err; }
    return entries.some((f) => /^libstd-[^/]+\.rlib$/.test(f) && isFileFollow(path.join(libDir, f)));
  };
  try {
    const sysroot = execFileSync('rustc', ['--print', 'sysroot'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 8000 }).trim();
    const rustlib = path.join(sysroot, 'lib', 'rustlib');
    if (isDirFollow(rustlib)) {
      const found = fs.readdirSync(rustlib)
        .filter((name) => isDirFollow(path.join(rustlib, name)) && hasStd(path.join(rustlib, name, 'lib')))
        .sort();
      return { ok: true, targets: found, error: null };
    }
    const ver = execFileSync('rustc', ['-vV'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 8000 });
    const hostMatch = ver.match(/^host:\s*(\S+)/m);
    if (hostMatch) {
      const libDir = execFileSync('rustc', ['--print', 'target-libdir', '--target', hostMatch[1]], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 8000 }).trim();
      if (hasStd(libDir)) return { ok: true, targets: [hostMatch[1]], error: null };
    }
    return { ok: true, targets: [], error: null };
  } catch (err) {
    return { ok: false, targets: [], error: `rustc target discovery failed: ${err.message}` };
  }
}

export function detectLocalRustTargets() {
  return probeLocalRustTargets().targets;
}

export function detectToolchains() {
  if (process.env.SPINA_TOOLCHAINS_OVERRIDE) {
    const allowed = new Set(process.env.SPINA_TOOLCHAINS_OVERRIDE.split(',').map((s) => s.trim()).filter(Boolean));
    return {
      map: Object.fromEntries(['macos', 'ios', 'android', 'harmony', 'windows', 'linux', 'web', 'tui'].map((p) => [p, allowed.has(p)])),
      overrideActive: true,
    };
  }
  const isMac = process.platform === 'darwin';
  const isWin = process.platform === 'win32';
  const androidHome = process.env.ANDROID_HOME;
  const devecoHome = process.env.DEVECO_SDK_HOME;
  return {
    map: {
      macos: isMac && hasBinary('swiftc'),
      ios: isMac && hasBinary('xcrun'),
      android: (hasBinary('kotlinc') && hasBinary('aapt2')) || (hasBinary('kotlinc') && hasAndroidBuildTool(androidHome)),
      harmony: hasBinary('hvigorw') || hasBinary('ohpm') || Boolean(devecoHome && (isExecFile(path.join(devecoHome, 'default', 'openharmony', 'toolchains', 'hdc')) || isExecFile(path.join(devecoHome, 'hmscore', 'default', 'toolchains', 'hdc')))),
      windows: isWin && (hasBinary('msbuild') || hasBinary('cl')),
      linux: hasBinary('cargo') && hasPkgConfig('gtk4'),
      web: hasBinary('node'),
      tui: hasBinary('go'),
      'browser-mv3': hasBinary('node'),
      cli: hasBinary('node') || hasBinary('go') || hasBinary('cargo'),
    },
    overrideActive: false,
  };
}

function makeCell(axis, row, col, applicable, reason, toolchainAvailable, passed, detail = '', extra = {}) {
  const hasReason = reason && reason.trim().length > 0 ? 1 : 0;
  const code = resolveCellStatus(applicable ? 1 : 0, hasReason, toolchainAvailable ? 1 : 0, passed ? 1 : 0);
  const status = CELL_STATUS_NAMES[code];
  const cell = { axis, row, col, status, code, ...extra };
  if (status === 'NOT_APPLICABLE') cell.reason = reason;
  if (status === 'UNPROVISIONED') cell.missing_toolchain = reason || col;
  if (detail) cell.detail = detail;
  return cell;
}

const CABI_PROTO_RES = Object.freeze({
  spina_kernel_abi_version: /\buint32_t\s+spina_kernel_abi_version\s*\(\s*void\s*\)\s*;/,
  spina_kernel_open: /\bint32_t\s+spina_kernel_open\s*\(\s*const\s+uint8_t\s*\*\s*\w*\s*,\s*size_t(?:\s+\w*)?\s*,\s*SpinaKernelHandle\s*\*\s*\*\s*\w*\s*,\s*SpinaBuf\s*\*\s*\w*\s*\)\s*;/,
  spina_kernel_dispatch: /\bint32_t\s+spina_kernel_dispatch\s*\(\s*SpinaKernelHandle\s*\*\s*\w*\s*,\s*const\s+uint8_t\s*\*\s*\w*\s*,\s*size_t(?:\s+\w*)?\s*,\s*SpinaBuf\s*\*\s*\w*\s*\)\s*;/,
  spina_kernel_snapshot: /\bint32_t\s+spina_kernel_snapshot\s*\(\s*SpinaKernelHandle\s*\*\s*\w*\s*,\s*SpinaBuf\s*\*\s*\w*\s*\)\s*;/,
  spina_kernel_poll_effects: /\bint32_t\s+spina_kernel_poll_effects\s*\(\s*SpinaKernelHandle\s*\*\s*\w*\s*,\s*uint32_t(?:\s+\w*)?\s*,\s*SpinaBuf\s*\*\s*\w*\s*\)\s*;/,
  spina_kernel_close: /\bvoid\s+spina_kernel_close\s*\(\s*SpinaKernelHandle\s*\*\s*\w*\s*\)\s*;/,
  spina_buf_free: /\bvoid\s+spina_buf_free\s*\(\s*SpinaBuf(?:\s+\w*)?\s*\)\s*;/,
});

function parseMachOPlatform(buf) {
  if (buf.length < 32) return null;
  const magic = buf.readUInt32LE(0);
  const le = magic === 0xfeedfacf || magic === 0xfeedface;
  const be = magic === 0xcffaedfe || magic === 0xcefaedfe;
  if (!le && !be) return null;
  const rd = (off) => (le ? buf.readUInt32LE(off) : buf.readUInt32BE(off));
  const is64 = magic === 0xfeedfacf || magic === 0xcffaedfe;
  const fileType = rd(12);
  // Require MH_DYLIB (6) or MH_BUNDLE (8); reject MH_OBJECT (1) and executables.
  if (fileType !== 6 && fileType !== 8) return null;
  const ncmds = rd(16);
  let off = is64 ? 32 : 28;
  for (let i = 0; i < ncmds && off + 8 <= buf.length; i++) {
    const cmd = rd(off);
    const cmdSize = rd(off + 4);
    if (cmdSize < 8 || off + cmdSize > buf.length) return null;
    if (cmd === 0x32 && cmdSize >= 12) return rd(off + 8); // LC_BUILD_VERSION: 1=macOS, 2=iOS, 7=iOSSim
    if (cmd === 0x24) return 1; // LC_VERSION_MIN_MACOSX
    if (cmd === 0x25) return 2; // LC_VERSION_MIN_IPHONEOS
    off += cmdSize;
  }
  return null;
}

function isElfSharedObject(buf) {
  if (buf.length < 20 || buf.readUInt32BE(0) !== 0x7f454c46) return false;
  const le = buf[5] === 1;
  const eType = le ? buf.readUInt16LE(16) : buf.readUInt16BE(16);
  return eType === 3; // ET_DYN (reject ET_REL=1 relocatable object)
}

function isPeBinary(buf) {
  if (buf.length < 64 || buf[0] !== 0x4d || buf[1] !== 0x5a) return false;
  const off = buf.readUInt32LE(60);
  if (off + 24 > buf.length || buf.readUInt32BE(off) !== 0x50450000) return false;
  const chars = buf.readUInt16LE(off + 22);
  return (chars & 0x2000) !== 0 || (chars & 0x0002) !== 0; // IMAGE_FILE_DLL or IMAGE_FILE_EXECUTABLE_IMAGE
}

function matchesPlatformFormat(platform, buf) {
  if (buf.length < 4) return false;
  if (platform === 'macos') return parseMachOPlatform(buf) === 1;
  if (platform === 'ios') { const p = parseMachOPlatform(buf); return p === 2 || p === 7; }
  if (platform === 'linux' || platform === 'android' || platform === 'harmony') return isElfSharedObject(buf);
  if (platform === 'windows') return isPeBinary(buf);
  if (platform === 'web') return buf.readUInt32BE(0) === 0x0061736d;
  return false;
}

function readUleb128(buf, pos, end) {
  let result = 0;
  let shift = 0;
  while (pos < end) {
    const byte = buf[pos++];
    result |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) return { val: result >>> 0, pos };
    shift += 7;
    if (shift > 35) return null;
  }
  return null;
}

export function wasmExportsMatch(buf, expectedSyms) {
  if (typeof WebAssembly !== 'undefined' && typeof WebAssembly.validate === 'function' && !WebAssembly.validate(buf)) {
    return false;
  }
  if (buf.length < 8 || buf.readUInt32LE(4) !== 1) return false;
  const types = [];
  const importedFuncTypes = [];
  const definedFuncTypes = [];
  let codeBodies = 0;
  const exported = new Map();
  let pos = 8;
  while (pos < buf.length) {
    const secId = buf[pos++];
    const secLenR = readUleb128(buf, pos, buf.length);
    if (!secLenR) return false;
    pos = secLenR.pos;
    const secEnd = pos + secLenR.val;
    if (secEnd > buf.length) return false;
    if (secId === 1) {
      const cntR = readUleb128(buf, pos, secEnd); if (!cntR) return false;
      let p = cntR.pos;
      for (let i = 0; i < cntR.val; i++) {
        if (p >= secEnd || buf[p++] !== 0x60) return false;
        const pCnt = readUleb128(buf, p, secEnd); if (!pCnt || pCnt.pos + pCnt.val > secEnd) return false;
        const params = [];
        p = pCnt.pos;
        for (let j = 0; j < pCnt.val; j++) params.push(buf[p++]);
        const rCnt = readUleb128(buf, p, secEnd); if (!rCnt || rCnt.pos + rCnt.val > secEnd) return false;
        const results = [];
        p = rCnt.pos;
        for (let j = 0; j < rCnt.val; j++) results.push(buf[p++]);
        types.push({ params, results });
      }
    } else if (secId === 2) {
      const cntR = readUleb128(buf, pos, secEnd); if (!cntR) return false;
      let p = cntR.pos;
      for (let i = 0; i < cntR.val; i++) {
        const mLen = readUleb128(buf, p, secEnd); if (!mLen || mLen.pos + mLen.val > secEnd) return false;
        p = mLen.pos + mLen.val;
        const nLen = readUleb128(buf, p, secEnd); if (!nLen || nLen.pos + nLen.val + 1 > secEnd) return false;
        p = nLen.pos + nLen.val;
        const kind = buf[p++];
        if (kind === 0) { const idx = readUleb128(buf, p, secEnd); if (!idx) return false; importedFuncTypes.push(idx.val); p = idx.pos; }
        else if (kind === 1) { if (p + 1 > secEnd) return false; p += 1; const lim = readUleb128(buf, p, secEnd); if (!lim) return false; p = lim.pos; const a = readUleb128(buf, p, secEnd); if (!a) return false; p = a.pos; if (buf[lim.pos - 1] & 1) { const b = readUleb128(buf, p, secEnd); if (!b) return false; p = b.pos; } }
        else if (kind === 2) { const lim = readUleb128(buf, p, secEnd); if (!lim) return false; p = lim.pos; const a = readUleb128(buf, p, secEnd); if (!a) return false; p = a.pos; if (lim.val & 1) { const b = readUleb128(buf, p, secEnd); if (!b) return false; p = b.pos; } }
        else if (kind === 3) { if (p + 2 > secEnd) return false; p += 2; }
        else return false;
      }
    } else if (secId === 3) {
      const cntR = readUleb128(buf, pos, secEnd); if (!cntR) return false;
      let p = cntR.pos;
      for (let i = 0; i < cntR.val; i++) {
        const tIdx = readUleb128(buf, p, secEnd); if (!tIdx) return false;
        definedFuncTypes.push(tIdx.val);
        p = tIdx.pos;
      }
    } else if (secId === 7) {
      const cntR = readUleb128(buf, pos, secEnd); if (!cntR) return false;
      let p = cntR.pos;
      for (let i = 0; i < cntR.val; i++) {
        const nameLenR = readUleb128(buf, p, secEnd); if (!nameLenR || nameLenR.pos + nameLenR.val + 1 > secEnd) return false;
        const name = buf.subarray(nameLenR.pos, nameLenR.pos + nameLenR.val).toString('utf8');
        p = nameLenR.pos + nameLenR.val;
        const kind = buf[p++];
        const idxR = readUleb128(buf, p, secEnd); if (!idxR) return false;
        p = idxR.pos;
        if (kind === 0) exported.set(name, idxR.val);
      }
    } else if (secId === 10) {
      const cntR = readUleb128(buf, pos, secEnd); if (!cntR) return false;
      codeBodies = cntR.val;
    }
    pos = secEnd;
  }
  const importedFuncs = importedFuncTypes.length;
  const definedFuncs = definedFuncTypes.length;
  const totalFuncs = importedFuncs + definedFuncs;
  if (definedFuncs === 0 || definedFuncs !== codeBodies) return false;
  return expectedSyms.every((sym) => {
    const idx = exported.get(sym);
    if (idx === undefined || idx < importedFuncs || idx >= totalFuncs) return false;
    if (Object.hasOwn(CABI_BYTES_WASM_SIGNATURES, sym)) {
      const expected = CABI_BYTES_WASM_SIGNATURES[sym];
      const actual = types[definedFuncTypes[idx - importedFuncs]];
      if (!actual) return false;
      if (actual.params.length !== expected.params.length || actual.results.length !== expected.results.length) return false;
      if (!expected.params.every((v, i) => actual.params[i] === v)) return false;
      if (!expected.results.every((v, i) => actual.results[i] === v)) return false;
    }
    return true;
  });
}

export function peExportsMatch(buf, expectedSyms) {
  if (!buf || buf.length < 64 || buf[0] !== 0x4d || buf[1] !== 0x5a) return false;
  const peOff = buf.readUInt32LE(60);
  if (peOff + 24 > buf.length || buf.readUInt32BE(peOff) !== 0x50450000) return false;
  const numSections = buf.readUInt16LE(peOff + 6);
  const sizeOfOpt = buf.readUInt16LE(peOff + 20);
  const optOff = peOff + 24;
  if (sizeOfOpt < 2 || optOff + sizeOfOpt > buf.length) return false;
  const optMagic = buf.readUInt16LE(optOff);
  const ddRel = optMagic === 0x10b ? 96 : optMagic === 0x20b ? 112 : -1;
  if (ddRel < 0 || sizeOfOpt < ddRel + 8) return false;
  const ddOff = optOff + ddRel;
  if (buf.readUInt32LE(ddOff - 4) < 1) return false;
  const exportRva = buf.readUInt32LE(ddOff);
  const exportSize = buf.readUInt32LE(ddOff + 4);
  if (exportRva === 0 || exportSize < 40) return false;
  const secOff = optOff + sizeOfOpt;
  if (secOff + numSections * 40 > buf.length) return false;
  const rvaToOff = (rva) => {
    for (let i = 0; i < numSections; i++) {
      const s = secOff + i * 40;
      const vSize = buf.readUInt32LE(s + 8);
      const vAddr = buf.readUInt32LE(s + 12);
      const rawSize = buf.readUInt32LE(s + 16);
      const rawPtr = buf.readUInt32LE(s + 20);
      if (rawPtr > buf.length || rawSize > buf.length - rawPtr) continue;
      const limit = vSize > 0 ? Math.min(vSize, rawSize) : rawSize;
      if (rva >= vAddr && rva - vAddr < limit) return rawPtr + (rva - vAddr);
    }
    return null;
  };
  const expDirOff = rvaToOff(exportRva);
  if (expDirOff === null || expDirOff + 40 > buf.length) return false;
  const numNames = buf.readUInt32LE(expDirOff + 24);
  const namesRva = buf.readUInt32LE(expDirOff + 32);
  if (expectedSyms.length === 0) return true;
  if (numNames === 0 || numNames > Math.floor(buf.length / 4)) return false;
  const namesOff = rvaToOff(namesRva);
  if (namesOff === null || namesOff + numNames * 4 > buf.length) return false;
  const names = new Set();
  for (let i = 0; i < numNames; i++) {
    const nameOff = rvaToOff(buf.readUInt32LE(namesOff + i * 4));
    if (nameOff === null) return false;
    let end = nameOff;
    while (end < buf.length && buf[end] !== 0) {
      if (buf[end] > 0x7f) return false;
      end++;
    }
    if (end >= buf.length) return false;
    names.add(buf.subarray(nameOff, end).toString('ascii'));
  }
  return expectedSyms.every((s) => names.has(s));
}

function parseDefinedNmSymbols(out) {
  const syms = new Set();
  for (const line of out.split(/\r?\n/)) {
    const m = line.match(/^\s*[0-9a-fA-F]+\s+([Tt])\s+([^\s]+)/);
    if (!m) continue;
    const name = m[2].replace(/^_/, '').split('@')[0];
    syms.add(name);
  }
  return syms;
}

function exportedSymbolsMatch(binPath, expectedSyms) {
  if (!hasBinary('nm')) return false;
  let out = '';
  try { out = execFileSync('nm', ['-gU', binPath], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }); } catch {}
  let defined = parseDefinedNmSymbols(out);
  if (expectedSyms.every((sym) => defined.has(sym))) return true;
  try {
    const dynOut = execFileSync('nm', ['-D', '--defined-only', binPath], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
    defined = parseDefinedNmSymbols(dynOut);
    return expectedSyms.every((sym) => defined.has(sym));
  } catch { return false; }
}

export function verifyPlatformAbiRecord(repoRoot, platform, rec, seenDigests, { artifactPathOverride = null } = {}) {
  if (!isPlainObject(rec) || typeof rec.artifact_path !== 'string' || typeof rec.artifact_sha256 !== 'string' || !Array.isArray(rec.symbols)) return null;
  if (!/^[0-9a-f]{64}$/.test(rec.artifact_sha256) || seenDigests.has(rec.artifact_sha256)) return null;
  const symSet = new Set(rec.symbols);
  if (rec.symbols.length !== CABI_BYTES_SYMBOLS.length || !CABI_BYTES_SYMBOLS.every((s) => symSet.has(s))) return null;
  const checkRel = artifactPathOverride ?? rec.artifact_path;
  let safe;
  try { safe = assertNoSymlinkEscape(repoRoot, path.join(repoRoot, checkRel)); } catch { return null; }
  let st;
  try { st = fs.lstatSync(safe); } catch { return null; }
  if (!st.isFile() || sha256File(safe) !== rec.artifact_sha256) return null;
  const buf = fs.readFileSync(safe);
  if (!matchesPlatformFormat(platform, buf)) return null;
  const isWasm = platform === 'web';
  const okSyms = isWasm ? wasmExportsMatch(buf, CABI_BYTES_SYMBOLS) : platform === 'windows' ? peExportsMatch(buf, CABI_BYTES_SYMBOLS) : exportedSymbolsMatch(safe, CABI_BYTES_SYMBOLS);
  if (!okSyms) return null;
  seenDigests.add(rec.artifact_sha256);
  return [...CABI_BYTES_SYMBOLS];
}

function loadCompiledAbiManifest(repoRoot, config) {
  const localPath = path.join(repoRoot, 'generated', 'abi-verified.json');
  const res = readJsonSafe(localPath, 'generated/abi-verified.json', { allowMissing: true });
  if (!res.missing) {
    if (!res.ok || !isPlainObject(res.value) || !isPlainObject(res.value.platforms)) return null;
    const fresh = checkAbiManifestFreshness(res.value, repoRoot, config);
    if (!fresh.ok) return null;
    const verified = Object.create(null);
    const seenDigests = new Set();
    for (const [p, rec] of Object.entries(res.value.platforms)) {
      const syms = verifyPlatformAbiRecord(repoRoot, p, rec, seenDigests);
      if (syms) verified[p] = syms;
    }
    return verified;
  }
  const cDir = contractsDirRel(config);
  const idxRel = (typeof config?.abi?.index_file === 'string' && config.abi.index_file)
    ? config.abi.index_file
    : (cDir === 'contracts' ? DEFAULT_ABI_INDEX_REL : `${cDir}/abi-index.json`);
  // Reuse strict abi-index validator so cell-matrix and `spina abi verify` never diverge.
  const idxRes = loadAndVerifyAbiIndex(repoRoot, config, idxRel);
  if (!idxRes.ok || idxRes.missing) return null;
  return idxRes.verifiedMap;
}

export function evaluateCellMatrix(repoRoot, config, { mode = 'dev', invariantResults = {}, toolchains = null, platformsOverride = null, includeCabi = true } = {}) {
  const envOverride = Boolean(process.env.SPINA_TOOLCHAINS_OVERRIDE);
  const injected = toolchains !== null;
  const detected = injected ? { map: toolchains, overrideActive: true } : detectToolchains();
  const tc = detected.overrideActive ? detected.map : { ...detected.map };
  if (!detected.overrideActive && (config.targets?.linux ?? 'rust') !== 'rust') {
    tc.linux = config.targets.linux === 'ts' ? hasBinary('node')
      : config.targets.linux === 'go' ? hasBinary('go')
        : true;
  }
  const cells = [];
  const errors = [];
  const warnings = [];
  const strictFailClosed = mode === 'release' || mode === 'pr';
  const activePlatforms = (mode !== 'release' && Array.isArray(platformsOverride))
    ? config.platforms.filter((pl) => platformsOverride.includes(pl))
    : config.platforms;
  const runCabi = strictFailClosed ? true : includeCabi;
  const prAllowUnprov = mode === 'pr'
    ? new Set(Array.isArray(config?.pr?.allow_unprovisioned) ? config.pr.allow_unprovisioned : [])
    : new Set();

  for (const res of Object.values(invariantResults)) {
    for (const w of res?.warnings ?? []) warnings.push(w);
  }
  if (envOverride || injected) {
    if (strictFailClosed) {
      errors.push(`INV_NO_SILENT_SKIP (${mode} mode): SPINA_TOOLCHAINS_OVERRIDE and injected toolchains are forbidden in ${mode} checks`);
    } else {
      warnings.push('SPINA_TOOLCHAINS_OVERRIDE is active (toolchain detection overridden)');
    }
  }

  const baseVerifierNames = [
    'INV_SPINA_CLEAN_GEN',
    'INV_SINGLE_TOKEN_SOT',
    'INV_ONE_OWNER_RATCHET',
    'INV_RT_AND_WIRING_ISOLATION',
    'INV_PLATFORM_BOUNDARY_AND_FAST_LOOP',
    'INV_ADAPTIVE_NO_DEVICE_HARDCODE',
    'INV_VARIANCE_HONESTY',
    'INV_CONTRACT_CONSUMPTION',
    'INV_I18N_PARITY',
    'INV_DISPATCH_OPS_PARITY',
    'INV_RUNTIME_FLOORS',
    'INV_ARCH_BOUNDARIES',
    'INV_HIG_CONFORMANCE',
    'INV_UX_PARITY',
    'INV_UI_OWNERSHIP_COMPLETE',
    'INV_JOURNAL_APPEND_ONLY',
    'INV_UI_CHANGE_ACCOUNTED',
    'INV_NO_FAKE_WAIVER',
    'INV_PROOF_DIFF_BOUNDED',
    'INV_HERMETIC_GATE',
  ];
  const verifierSet = new Set(baseVerifierNames);
  if (Object.hasOwn(invariantResults, 'INV_EVIDENCE_COVERAGE')) verifierSet.add('INV_EVIDENCE_COVERAGE');
  for (const k of Object.keys(invariantResults)) {
    if (k !== 'INV_NO_SILENT_SKIP') verifierSet.add(k);
  }
  const verifierNames = [...verifierSet];

  const p = resolvePaths(config);
  const allPlatformPrefixes = ['apple', 'android', 'harmony', 'windows', 'linux', 'web', 'tui'].map((k) => `${p[k]}/`);
  const sharedPrefixes = [`${p.core}/`, `${p.core_rt}/`, `${p.daemon}/`, 'contracts/', 'generated/'];
  const cleanGenDetail = (platform, res) => {
    const errs = res?.errors ?? [];
    if (errs.length === 0) return 'missing verifier result for INV_SPINA_CLEAN_GEN';
    const platKey = platform === 'macos' || platform === 'ios' ? 'apple' : platform;
    const platPrefix = `${p[platKey]}/`;
    const platErr = errs.find((e) => e.includes(platPrefix));
    if (platErr) return platErr;
    const platDrift = (res?.drifted ?? []).find((d) => d.startsWith(platPrefix));
    if (platDrift) return `drifted artifact: ${platDrift}`;
    const sharedErr = errs.find((e) => sharedPrefixes.some((sp) => e.includes(sp)) || e.includes('spina.lock'));
    if (sharedErr && !allPlatformPrefixes.some((pp) => pp !== platPrefix && sharedErr.includes(pp))) {
      return `shared contract/lock error: ${sharedErr}`;
    }
    return `shared/cross-platform INV_SPINA_CLEAN_GEN failure (${errs.length} error(s))`;
  };

  // 1. (platform × verifier) static/contract matrix
  for (const platform of activePlatforms) {
    for (const v of verifierNames) {
      const res = Object.hasOwn(invariantResults, v) ? invariantResults[v] : null;
      if (res && typeof res.skipped_reason === 'string' && res.skipped_reason.trim().length > 0) {
        cells.push(makeCell('platform_x_verifier', platform, v, false, res.skipped_reason, true, true));
        continue;
      }
      if (res && res.verdict === 'NOT_APPLICABLE') {
        cells.push(makeCell('platform_x_verifier', platform, v, false, `${v} not applicable`, true, true));
        continue;
      }
      if (res && res.verdict === 'UNPROVISIONED') {
        cells.push(makeCell('platform_x_verifier', platform, v, true, `${v}-evidence`, false, false, res.errors?.[0] ?? `${v} is UNPROVISIONED`));
        continue;
      }
      const passed = res ? Boolean(res.ok) : false;
      const available = Object.hasOwn(tc, platform) ? Boolean(tc[platform]) : false;
      const detail = passed ? '' : (v === 'INV_SPINA_CLEAN_GEN' ? cleanGenDetail(platform, res) : (res?.errors?.[0] ?? `missing verifier result for ${v}`));
      cells.push(makeCell(
        'platform_x_verifier', platform, v, true, available ? '' : `${platform}-toolchain`,
        available, passed, detail,
      ));
    }
  }

  // 2. (c_abi_symbol × platform) — separates declaration vs compiled-symbol verification!
  let abiHashFailed = false;
  if (runCabi && config.archetype === 'inproc' && config.core.bridge === 'cabi-bytes') {
    const headerPath = path.join(repoRoot, p.core, 'include', 'spina_kernel.h');
    const headerText = fs.existsSync(headerPath) ? stripComments(fs.readFileSync(headerPath, 'utf8')) : '';
    let compiledPlatforms = null;
    try { compiledPlatforms = loadCompiledAbiManifest(repoRoot, config); } catch (err) {
      abiHashFailed = true;
      errors.push(`INV_NO_SILENT_SKIP: failed hashing contract/core inputs for ABI verification: ${err.message}`);
    }
    const linuxTarget = config.targets?.linux ?? 'rust';
    const bridgeFiles = {
      macos: `${p.apple}/Generated/SpinaKernelBridge.generated.swift`,
      ios: `${p.apple}/Generated/SpinaKernelBridge.generated.swift`,
      android: `${p.android}/generated/SpinaKernelBridge.generated.kt`,
      harmony: `${p.harmony}/generated/SpinaKernelBridge.generated.ets`,
      windows: `${p.windows}/Generated/SpinaKernelBridge.g.cs`,
      linux: linuxTarget === 'go'
        ? `${p.linux}/generated/spina_kernel_bridge.go`
        : `${p.linux}/generated/spina-kernel-bridge.generated.ts`,
      web: `${p.web}/generated/spina-kernel-bridge.generated.ts`,
    };
    for (const sym of CABI_BYTES_SYMBOLS) {
      const hdrProtoRe = CABI_PROTO_RES[sym];
      const stubRe = new RegExp(`["']${sym}["']|\\b${sym}\\s*\\(`);
      for (const platform of activePlatforms) {
        const abiPlatMode = config?.abi?.platform_modes?.[platform] ?? null;
        if (abiPlatMode === 'native_port') {
          cells.push(makeCell('cabi_x_platform', sym, platform, false, `abi.platform_modes.${platform} = "native_port" (no C-ABI bridge expected)`, true, true));
          continue;
        }
        if (abiPlatMode === 'none') {
          cells.push(makeCell('cabi_x_platform', sym, platform, false, `abi.platform_modes.${platform} = "none"`, true, true));
          continue;
        }
        if (platform === 'linux' && linuxTarget === 'rust') {
          cells.push(makeCell('cabi_x_platform', sym, platform, false, 'direct Cargo link in gtk4-rs', true, true));
          continue;
        }
        if (platform === 'linux' && linuxTarget === 'none') {
          cells.push(makeCell('cabi_x_platform', sym, platform, false, 'targets.linux = "none" (no Spina code bridge emitted)', true, true));
          continue;
        }
        if (platform === 'tui') {
          cells.push(makeCell('cabi_x_platform', sym, platform, false, 'tui modality has no generated C-ABI bridge stub', true, true));
          continue;
        }
        if ((platform === 'browser-mv3' || platform === 'cli') && abiPlatMode !== 'cabi-bytes') {
          cells.push(makeCell('cabi_x_platform', sym, platform, false, `surface "${platform}" has no generated C-ABI bridge stub`, true, true));
          continue;
        }
        const rel = bridgeFiles[platform];
        const abs = rel ? path.join(repoRoot, rel) : null;
        const stubText = abs && fs.existsSync(abs) ? stripComments(fs.readFileSync(abs, 'utf8')) : '';
        const declared = hdrProtoRe.test(headerText) && stubRe.test(stubText);
        const compiledList = compiledPlatforms && Array.isArray(compiledPlatforms[platform]) ? compiledPlatforms[platform] : null;
        const compiledVerified = Boolean(compiledList && compiledList.includes(sym));
        const observableFail = !declared || (Boolean(compiledList) && !compiledVerified);
        const available = observableFail ? true : Boolean(tc[platform]) && Boolean(compiledList);
        const missingReason = !tc[platform] ? `${platform}-toolchain` : 'compiled-abi-manifest (generated/abi-verified.json)';
        cells.push(makeCell(
          'cabi_x_platform', sym, platform, true, available ? '' : missingReason,
          available, declared && compiledVerified,
          !declared ? `symbol "${sym}" missing in header or ${rel}` : (compiledList && !compiledVerified ? `symbol "${sym}" missing from compiled manifest` : ''),
          { declaration_status: declared ? 'DECLARED' : 'MISSING', compiled_verified: compiledVerified },
        ));
      }
    }
  }

  // 3. Guard-level UNPROVISIONED dependencies (e.g., absent external secret_patterns.json).
  for (const res of Object.values(invariantResults)) {
    for (const u of res?.unprovisioned_checks ?? []) {
      cells.push(makeCell(u.axis, u.row, u.col, true, u.missing_toolchain, false, false));
    }
  }

  let failCount = 0;
  let unprovisionedCount = 0;
  let expectedUnprovisionedCount = 0;
  let unexpectedUnprovisionedCount = 0;
  for (const c of cells) {
    if (c.status === 'FAIL') failCount++;
    else if (c.status === 'UNPROVISIONED') {
      unprovisionedCount++;
      const cellPlat = c.axis === 'platform_x_verifier'
        ? c.row
        : (c.axis === 'cabi_x_platform'
            ? c.col
            : (c.axis === 'evidence_target' ? String(c.col ?? '').split(':')[0] : null));
      if (mode === 'pr' && cellPlat && prAllowUnprov.has(cellPlat)) {
        c.expected_unprovisioned = true;
        expectedUnprovisionedCount++;
      } else {
        unexpectedUnprovisionedCount++;
      }
    }
  }
  const modeCode = strictFailClosed ? 1 : 0;
  const overrideFail = detected.overrideActive && strictFailClosed;
  const gatedUnprov = mode === 'pr' ? unexpectedUnprovisionedCount : unprovisionedCount;
  const verdictCode = (overrideFail || abiHashFailed) ? GATE_VERDICT.GATE_FAIL : evaluateMatrixGate(modeCode, failCount, gatedUnprov, 0);
  if (failCount > 0) {
    errors.push(`${failCount} cell(s) resolved to FAIL`);
  }
  if (mode === 'release' && unprovisionedCount > 0) {
    errors.push(`INV_NO_SILENT_SKIP (release mode): ${unprovisionedCount} UNPROVISIONED cell(s) fail closed`);
  }
  if (mode === 'pr' && unexpectedUnprovisionedCount > 0) {
    errors.push(`INV_NO_SILENT_SKIP (pr mode): ${unexpectedUnprovisionedCount} unexpected UNPROVISIONED cell(s) fail closed`);
  }
  if (mode === 'pr' && expectedUnprovisionedCount > 0) {
    warnings.push(`INV_NO_SILENT_SKIP (pr mode): ${expectedUnprovisionedCount} expected UNPROVISIONED cell(s) allowed via [pr].allow_unprovisioned`);
  }
  if (unprovisionedCount > 0 && mode === 'dev') {
    warnings.push(`INV_NO_SILENT_SKIP (dev mode): ${unprovisionedCount} UNPROVISIONED cell(s) surfaced (not PASS)`);
  }

  return {
    ok: verdictCode === GATE_VERDICT.GATE_PASS || (mode === 'dev' && verdictCode === GATE_VERDICT.GATE_DEV_UNPROVISIONED_WARN) || (mode === 'pr' && verdictCode === GATE_VERDICT.GATE_PASS),
    verdict: verdictCode === GATE_VERDICT.GATE_PASS ? (mode === 'pr' && expectedUnprovisionedCount > 0 ? 'UNPROVISIONED_ALLOWED' : 'PASS') : verdictCode === GATE_VERDICT.GATE_DEV_UNPROVISIONED_WARN ? 'UNPROVISIONED' : 'FAIL',
    verdictCode,
    mode,
    toolchains_override_active: detected.overrideActive,
    counts: {
      total: cells.length,
      pass: cells.filter((c) => c.status === 'PASS').length,
      fail: cells.filter((c) => c.status === 'FAIL').length,
      not_applicable: cells.filter((c) => c.status === 'NOT_APPLICABLE').length,
      unprovisioned: unprovisionedCount,
      ...(mode === 'pr' ? { expected_unprovisioned: expectedUnprovisionedCount, unexpected_unprovisioned: unexpectedUnprovisionedCount } : {}),
    },
    cells,
    errors,
    warnings,
  };
}
