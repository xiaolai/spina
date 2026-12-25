/**
 * Runtime environment, toolchain version fingerprinting, and Legion-13 projects.json resolver.
 * Never embeds private hostnames/IPs; resolves ssh:linux_avx2 and shadow repos at runtime.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execSafe, firstLine, hasBin } from './proc.mjs';

export function resolveLegionRoot() {
  if (process.env.LEGION13_ROOT) return path.resolve(process.env.LEGION13_ROOT);
  return path.join(os.homedir(), 'Legion-13');
}

export function loadProjectsConfig() {
  const cfgPath = path.join(resolveLegionRoot(), 'projects.json');
  try {
    return JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
  } catch {
    return null;
  }
}

export function resolveRemoteHost(role) {
  const cfg = loadProjectsConfig();
  const entry = cfg?.remote_hosts?.[role];
  if (typeof entry === 'string' && entry.trim().length > 0) return entry.trim();
  return null;
}

export function resolveShadowRepo(spec) {
  if (spec.includes('=')) {
    const idx = spec.indexOf('=');
    const name = spec.slice(0, idx).trim();
    const rawPath = spec.slice(idx + 1).trim();
    if (!name || !rawPath) return { name: name || spec, path: null };
    return { name, path: path.resolve(rawPath) };
  }
  const cfg = loadProjectsConfig();
  const projs = cfg?.projects;
  const hit = Array.isArray(projs) ? projs.find((p) => p?.id === spec) : (projs && typeof projs === 'object' ? projs[spec] : null);
  const candidate = hit?.git_root || hit?.local_path;
  if (typeof candidate === 'string' && candidate.length > 0 && fs.existsSync(candidate)) {
    const mainSub = path.join(candidate, 'main');
    if (hit?.layout === 'worktree-hub' && fs.existsSync(mainSub) && !hit?.git_root) return { name: spec, path: mainSub };
    return { name: spec, path: candidate };
  }
  return { name: spec, path: null };
}

function probeVersion(bin, args) {
  if (!hasBin(bin)) return { status: 'UNPROVISIONED', version: null };
  const res = execSafe(bin, args, { timeout: 8000 });
  if (!res.ok) return { status: 'UNPROVISIONED', version: null };
  return { status: 'FOUND', version: firstLine(res) || 'unknown' };
}

export function detectLocalToolchains() {
  const clang = probeVersion('clang', ['--version']);
  const clangpp = probeVersion('clang++', ['--version']);
  const rustc = probeVersion('rustc', ['--version']);
  const cargo = probeVersion('cargo', ['--version']);
  const swiftc = probeVersion('swiftc', ['--version']);
  const go = probeVersion('go', ['version']);
  const dotnet = probeVersion('dotnet', ['--version']);
  const tsc = probeVersion('tsc', ['--version']);
  const msgfmt = probeVersion('msgfmt', ['--version']);
  const xmllint = probeVersion('xmllint', ['--version']);
  const node = probeVersion('node', ['--version']);
  const python3 = probeVersion('python3', ['--version']);

  let iosSdkPath = null;
  let macosSdkPath = null;
  let xcstringstool = { status: 'UNPROVISIONED', version: null };
  if (process.platform === 'darwin' && hasBin('xcrun')) {
    const iSdk = execSafe('xcrun', ['--sdk', 'iphoneos', '--show-sdk-path'], { timeout: 8000 });
    if (iSdk.ok && iSdk.stdout.trim()) iosSdkPath = iSdk.stdout.trim();
    const mSdk = execSafe('xcrun', ['--sdk', 'macosx', '--show-sdk-path'], { timeout: 8000 });
    if (mSdk.ok && mSdk.stdout.trim()) macosSdkPath = mSdk.stdout.trim();
    const xcs = execSafe('xcrun', ['--find', 'xcstringstool'], { timeout: 8000 });
    if (xcs.ok && xcs.stdout.trim()) {
      xcstringstool = { status: 'FOUND', version: xcs.stdout.trim() };
    }
  }

  let hasWasm32 = false;
  if (rustc.status === 'FOUND' && hasBin('rustup')) {
    const targets = execSafe('rustup', ['target', 'list', '--installed'], { timeout: 8000 });
    if (targets.ok) hasWasm32 = targets.stdout.split(/\r?\n/).some((l) => l.trim() === 'wasm32-unknown-unknown');
  }

  const isExecFile = (p) => { try { return fs.statSync(p).isFile() && (fs.accessSync(p, fs.constants.X_OK) ?? true); } catch { return false; } };
  const hasGtk4 = hasBin('pkg-config') && execSafe('pkg-config', ['--exists', 'gtk4'], { timeout: 5000 }).ok;
  const hasKotlinc = hasBin('kotlinc');
  let aapt2Path = hasBin('aapt2') ? execSafe('which', ['aapt2'], { timeout: 5000 }).stdout.trim() : null;
  if (!aapt2Path && process.env.ANDROID_HOME) {
    const btDir = path.join(process.env.ANDROID_HOME, 'build-tools');
    try {
      for (const v of fs.readdirSync(btDir).sort()) {
        const cand = path.join(btDir, v, 'aapt2');
        if (isExecFile(cand)) { aapt2Path = cand; break; }
      }
    } catch {}
  }
  const hasAapt2 = Boolean(aapt2Path);
  const hasHvigorw = hasBin('hvigorw');
  const hasWinUi = process.platform === 'win32' && hasBin('msbuild') && Boolean(process.env.WINUI_XAML_COMPILER) && isExecFile(process.env.WINUI_XAML_COMPILER);

  const secretPath = path.join(resolveLegionRoot(), 'scripts', 'secret_patterns.json');
  const secretCatalog = fs.existsSync(secretPath) ? { status: 'FOUND', path: secretPath } : { status: 'UNPROVISIONED', path: secretPath };

  return {
    host_platform: `${process.platform}/${process.arch}`,
    tools: {
      clang,
      clangpp,
      rustc,
      cargo,
      swiftc,
      xcstringstool,
      go,
      dotnet,
      tsc,
      msgfmt,
      xmllint,
      node,
      python3,
      wasm32_target: { status: hasWasm32 ? 'FOUND' : 'UNPROVISIONED', version: hasWasm32 ? 'wasm32-unknown-unknown' : null },
      ios_sdk: { status: iosSdkPath ? 'FOUND' : 'UNPROVISIONED', version: iosSdkPath ? path.basename(iosSdkPath) : null, path: iosSdkPath },
      macos_sdk: { status: macosSdkPath ? 'FOUND' : 'UNPROVISIONED', version: macosSdkPath ? path.basename(macosSdkPath) : null, path: macosSdkPath },
      gtk4_local: { status: hasGtk4 ? 'FOUND' : 'UNPROVISIONED', version: hasGtk4 ? firstLine(execSafe('pkg-config', ['--modversion', 'gtk4'])) : null },
      kotlinc: { status: hasKotlinc ? 'FOUND' : 'UNPROVISIONED', version: null },
      aapt2: { status: hasAapt2 ? 'FOUND' : 'UNPROVISIONED', version: null, path: aapt2Path },
      hvigorw: { status: hasHvigorw ? 'FOUND' : 'UNPROVISIONED', version: null },
      winui3_xaml: { status: hasWinUi ? 'FOUND' : 'UNPROVISIONED', version: null },
      secret_catalog: secretCatalog,
    },
  };
}
