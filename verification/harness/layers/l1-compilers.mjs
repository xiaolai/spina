/**
 * Layer 1 — Real-Compiler Matrix (zero mock compilers).
 * Generates all 5 archetype/bridge/transport scaffolds into isolated temp dirs and
 * invokes real installed compilers/validators, reporting absent SDKs honestly as UNPROVISIONED.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { initProject } from '../../../src/emitters/scaffold.mjs';
import { buildAbi, verifyAbi } from '../../../src/invariants/abi.mjs';
import { findDuplicateJsonKey } from '../../../src/kernel/utils.mjs';
import { sha256Text } from '../lib/schema.mjs';
import { resolveRemoteHost } from '../lib/env.mjs';
import { cleanGitEnv, execSafe } from '../lib/proc.mjs';

const PROFILES = [
  { id: 'inproc_cabi', args: { archetype: 'inproc', bridge: 'cabi-bytes', audioRt: false, all: true } },
  { id: 'inproc_audio_rt', args: { archetype: 'inproc', bridge: 'cabi-bytes', audioRt: true, all: true } },
  { id: 'inproc_uniffi', args: { archetype: 'inproc', bridge: 'uniffi', audioRt: false, all: true } },
  { id: 'daemon_http', args: { archetype: 'daemon', transport: 'loopback-http', all: true } },
  { id: 'daemon_uds', args: { archetype: 'daemon', transport: 'uds', all: true } },
  { id: 'inproc_adaptive', args: { archetype: 'inproc', bridge: 'cabi-bytes', audioRt: false, adaptive: true, all: true } },
  { id: 'daemon_adaptive', args: { archetype: 'daemon', transport: 'loopback-http', adaptive: true, all: true } },
];

const GTK_PROBE_C = `#include <gtk/gtk.h>
#include <stdio.h>
static int g_errs = 0;
static void on_err(GtkCssProvider *p, GtkCssSection *s, GError *e, gpointer u) {
  (void)p; (void)s; (void)u;
  fprintf(stderr, "GTK4 CSS error: %s\\n", e ? e->message : "unknown");
  g_errs++;
}
int main(int argc, char **argv) {
  if (argc < 2) return 2;
  gchar *buf = NULL; gsize len = 0; GError *ioe = NULL;
  if (!g_file_get_contents(argv[1], &buf, &len, &ioe)) {
    fprintf(stderr, "read error: %s\\n", ioe ? ioe->message : "?"); return 2;
  }
  GtkCssProvider *prov = gtk_css_provider_new();
  g_signal_connect(prov, "parsing-error", G_CALLBACK(on_err), NULL);
  gtk_css_provider_load_from_string(prov, buf);
  g_object_unref(prov); g_free(buf);
  return g_errs > 0 ? 1 : 0;
}
`;

export function validateCssSyntax(cssText) {
  let depth = 0;
  let inComment = false;
  let inQuote = null;
  for (let i = 0; i < cssText.length; i++) {
    const ch = cssText[i];
    const next = cssText[i + 1];
    if (inComment) { if (ch === '*' && next === '/') { inComment = false; i++; } continue; }
    if (inQuote) { if (ch === '\\') i++; else if (ch === inQuote) inQuote = null; continue; }
    if (ch === '/' && next === '*') { inComment = true; i++; continue; }
    if (ch === '"' || ch === "'") { inQuote = ch; continue; }
    if (ch === '{') depth++;
    else if (ch === '}') { depth--; if (depth < 0) return 'unmatched closing brace "}"'; }
  }
  if (inComment) return 'unterminated block comment';
  if (inQuote) return `unterminated string literal (${inQuote})`;
  if (depth !== 0) return `unbalanced braces (depth=${depth})`;
  return null;
}

function cell(profile, artifact, validator, status, detail = '', warnings = []) {
  const out = { profile, artifact, validator, status };
  if (detail) out.detail = detail.slice(0, 600);
  if (warnings.length > 0) out.warnings = warnings.slice(0, 10);
  return out;
}

function runDotnetCheck(tmpDir, csFiles, propsPath, allowUnsafeFlag) {
  const projDir = path.join(tmpDir, allowUnsafeFlag ? 'dotnet-unsafe' : (propsPath ? 'dotnet-props' : 'dotnet-strict'));
  const emptySrc = path.join(projDir, 'empty-nuget');
  fs.mkdirSync(emptySrc, { recursive: true });
  const importLine = propsPath ? `  <Import Project="${propsPath}" />\n` : '';
  const unsafeLine = allowUnsafeFlag ? '    <AllowUnsafeBlocks>true</AllowUnsafeBlocks>\n' : '';
  const compileLines = csFiles.map((f) => `    <Compile Include="${f}" />`).join('\n');
  fs.writeFileSync(path.join(projDir, 'SpinaCheck.csproj'),
    `<Project Sdk="Microsoft.NET.Sdk">\n  <PropertyGroup>\n    <TargetFramework>net9.0</TargetFramework>\n    <ImplicitUsings>disable</ImplicitUsings>\n    <Nullable>enable</Nullable>\n    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>\n    <EnableDefaultCompileItems>false</EnableDefaultCompileItems>\n${unsafeLine}  </PropertyGroup>\n${importLine}  <ItemGroup>\n${compileLines}\n  </ItemGroup>\n</Project>\n`);
  return execSafe('dotnet', ['build', '--source', emptySrc, '-nologo', '--warnaserror', path.join(projDir, 'SpinaCheck.csproj')], {
    cwd: projDir,
    env: cleanGitEnv({ DOTNET_NOLOGO: '1', DOTNET_CLI_TELEMETRY_OPTOUT: '1' }),
    timeout: 60000,
  });
}

function runGtk4ProbeLocal(cssText, tmpDir, id) {
  const src = path.join(tmpDir, `gtk_${id}.c`);
  const bin = path.join(tmpDir, `gtk_${id}`);
  const css = path.join(tmpDir, `gtk_${id}.css`);
  fs.writeFileSync(src, GTK_PROBE_C);
  fs.writeFileSync(css, cssText);
  const cf = execSafe('pkg-config', ['--cflags', 'gtk4'], { timeout: 5000 });
  const lf = execSafe('pkg-config', ['--libs', 'gtk4'], { timeout: 5000 });
  if (!cf.ok || !lf.ok) return { status: 'UNPROVISIONED', detail: 'pkg-config gtk4 failed locally' };
  const cArgs = [...cf.stdout.trim().split(/\s+/).filter(Boolean), src, '-o', bin, ...lf.stdout.trim().split(/\s+/).filter(Boolean)];
  const cc = execSafe('cc', cArgs, { timeout: 30000 });
  if (!cc.ok) return { status: 'FAIL', detail: cc.stderr || cc.stdout };
  const run = execSafe(bin, [css], { timeout: 15000 });
  return { status: run.ok ? 'PASS' : 'FAIL', detail: run.ok ? '' : (run.stderr || run.stdout) };
}

function runRemoteGtk4Probe(cssText) {
  const host = resolveRemoteHost('linux_avx2');
  if (!host) return { status: 'UNPROVISIONED', detail: 'remote_hosts.linux_avx2 not found in projects.json' };
  const cssB64 = Buffer.from(cssText, 'utf8').toString('base64');
  const srcB64 = Buffer.from(GTK_PROBE_C, 'utf8').toString('base64');
  const script = `set -eu\nD=$(mktemp -d)\ntrap 'rm -rf "$D"' EXIT\nprintf '%s' '${cssB64}' | base64 -d > "$D/tokens.css"\nprintf '%s' '${srcB64}' | base64 -d > "$D/probe.c"\ngcc $(pkg-config --cflags gtk4) "$D/probe.c" -o "$D/probe" $(pkg-config --libs gtk4)\n"$D/probe" "$D/tokens.css"\n`;
  const res = execSafe('ssh', ['-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', host, 'sh', '-s'], { input: script, timeout: 60000 });
  return { status: res.ok ? 'PASS' : 'FAIL', detail: res.ok ? '' : (res.stderr || res.stdout) };
}

function verifyHarmonyParityAndSyntax(appDir, tmpDir, tools, profileId, cells, isCabi = false, isAdaptive = false) {
  const basePath = path.join(appDir, 'harmony/entry/src/main/resources/base/element/color.json');
  const darkPath = path.join(appDir, 'harmony/entry/src/main/resources/dark/element/color.json');
  try {
    const b = JSON.parse(fs.readFileSync(basePath, 'utf8'));
    const d = JSON.parse(fs.readFileSync(darkPath, 'utf8'));
    const ok = JSON.stringify((b.color ?? []).map((x) => x.name).sort()) === JSON.stringify((d.color ?? []).map((x) => x.name).sort());
    cells.push(cell(profileId, 'harmony/.../color.json', 'json-dark-parity', ok ? 'PASS' : 'FAIL', ok ? '' : 'light/dark key mismatch'));
  } catch (err) {
    cells.push(cell(profileId, 'harmony/.../color.json', 'json-dark-parity', 'FAIL', err.message));
  }
  const etsFiles = ['SpinaTokens.generated.ets', 'SpinaDefaults.generated.ets', ...(isCabi ? ['SpinaKernelBridge.generated.ets'] : []), ...(isAdaptive ? ['SpinaAdaptive.generated.ets'] : [])].map((f) => path.join(appDir, 'harmony/generated', f));
  if (etsFiles.some((f) => !fs.existsSync(f) || fs.statSync(f).size === 0)) cells.push(cell(profileId, 'harmony/generated/*.ets', 'tsc-ambient', 'FAIL', 'missing or empty HarmonyOS generated .ets file(s)'));
  else if (tools.tsc.status !== 'FOUND') cells.push(cell(profileId, 'harmony/generated/*.ets', 'tsc-ambient', 'UNPROVISIONED', 'tsc not installed locally'));
  else {
    const synDir = path.join(tmpDir, 'ets-syntax');
    fs.mkdirSync(synDir, { recursive: true });
    const amb = path.join(synDir, 'ambient.d.ts');
    fs.writeFileSync(amb, 'declare type Resource = unknown;\ndeclare function $r(key: string): Resource;\ndeclare const Sendable: ClassDecorator;\n');
    const copies = etsFiles.map((f) => { const dst = path.join(synDir, path.basename(f, '.ets') + '.ts'); fs.writeFileSync(dst, fs.readFileSync(f, 'utf8')); return dst; });
    const res = execSafe('tsc', ['--noEmit', '--target', 'ES2022', '--module', 'ESNext', '--lib', 'ES2022', amb, ...copies], { timeout: 30000 });
    cells.push(cell(profileId, 'harmony/generated/*.ets', 'tsc-ambient', res.ok ? 'SYNTAX_ONLY' : 'FAIL', res.ok ? 'ArkTS compiler absent; syntax parsed only' : (res.stdout || res.stderr)));
  }
  const hvOk = tools.hvigorw.status === 'FOUND' && execSafe('hvigorw', ['--version'], { timeout: 10000 }).ok;
  cells.push(cell(profileId, 'harmony/generated/*.ets', 'hvigorw-arkts', 'UNPROVISIONED', hvOk ? 'hvigorw invoked (--version OK); full HAP project build requires HarmonyOS workspace' : 'DevEco Studio / hvigorw not installed locally'));
}

export function runLayer1({ toolchains, remoteLinux = false, requireGtk4 = false }) {
  const t0 = performance.now();
  const tools = toolchains.tools;
  const cells = [];
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'spina-harness-l1-'));
  const gtkEntries = [];

  try {
    for (const prof of PROFILES) {
      const appDir = path.join(root, prof.id);
      const outDir = path.join(root, `${prof.id}-out`);
      fs.mkdirSync(outDir, { recursive: true });
      const init = initProject(appDir, { name: `spina_${prof.id}`, ...prof.args });
      if (!init.ok) { cells.push(cell(prof.id, 'scaffold', 'spina.init', 'FAIL', init.errors.join('; '))); continue; }

      const isCabi = prof.args.bridge === 'cabi-bytes';
      const isDaemon = prof.args.archetype === 'daemon';
      const isRt = Boolean(prof.args.audioRt);
      const isAdaptive = Boolean(prof.args.adaptive);
      const reqCheck = (rel, validator, fn) => {
        const abs = path.join(appDir, rel);
        if (!fs.existsSync(abs) || fs.statSync(abs).size === 0) { cells.push(cell(prof.id, rel, validator, 'FAIL', `required artifact missing or empty: ${rel}`)); return; }
        fn(abs);
      };

      // C11 & C++17 header check + real 7-symbol cdylib compile & abi verify
      if (isCabi) reqCheck('core/include/spina_kernel.h', 'clang-c11', (hdr) => {
        if (tools.clang.status !== 'FOUND') cells.push(cell(prof.id, 'core/include/spina_kernel.h', 'clang-c11', 'UNPROVISIONED', 'clang absent'));
        else { const r = execSafe('clang', ['-fsyntax-only', '-std=c11', '-Wall', '-Wextra', '-Werror', '-pedantic', '-x', 'c', hdr]); cells.push(cell(prof.id, 'core/include/spina_kernel.h', 'clang-c11', r.ok ? 'PASS' : 'FAIL', r.ok ? '' : (r.stderr || r.stdout))); }
        if (tools.clangpp.status !== 'FOUND') cells.push(cell(prof.id, 'core/include/spina_kernel.h', 'clang++-c++17', 'UNPROVISIONED', 'clang++ absent'));
        else { const r = execSafe('clang++', ['-fsyntax-only', '-std=c++17', '-Wall', '-Wextra', '-Werror', '-x', 'c++', hdr]); cells.push(cell(prof.id, 'core/include/spina_kernel.h', 'clang++-c++17', r.ok ? 'PASS' : 'FAIL', r.ok ? '' : (r.stderr || r.stdout))); }
      });
      if (isCabi) reqCheck('core/src/lib.rs', 'spina-abi-build', () => {
        const wantPlats = [
          ...(process.platform === 'darwin' ? ['macos', 'ios'] : []),
          ...(process.platform === 'linux' ? ['linux'] : []),
          'web',
        ];
        if (tools.rustc.status !== 'FOUND') {
          for (const pl of wantPlats) cells.push(cell(prof.id, `generated/artifacts/${pl}`, `rustc-cdylib-${pl}`, 'UNPROVISIONED', 'rustc absent'));
          cells.push(cell(prof.id, 'generated/abi-verified.json', 'spina-abi-verify', 'UNPROVISIONED', 'rustc absent'));
          return;
        }
        const bRes = buildAbi(appDir, { platforms: wantPlats });
        for (const pl of wantPlats) {
          const isBuilt = (bRes.built ?? []).includes(pl);
          const unp = (bRes.unprovisioned ?? []).find((u) => u.platform === pl);
          if (isBuilt) cells.push(cell(prof.id, `generated/artifacts/${pl}`, `rustc-cdylib-${pl}`, 'PASS'));
          else if (unp) cells.push(cell(prof.id, `generated/artifacts/${pl}`, `rustc-cdylib-${pl}`, 'UNPROVISIONED', unp.reason));
          else cells.push(cell(prof.id, `generated/artifacts/${pl}`, `rustc-cdylib-${pl}`, 'FAIL', bRes.errors.join('; ')));
        }
        if ((bRes.built ?? []).length > 0 && bRes.ok) {
          const vRes = verifyAbi(appDir);
          cells.push(cell(prof.id, 'generated/abi-verified.json', 'spina-abi-verify', vRes.ok ? 'PASS' : 'FAIL', vRes.ok ? '' : vRes.errors.join('; ')));
        } else {
          cells.push(cell(prof.id, 'generated/abi-verified.json', 'spina-abi-verify', bRes.ok ? 'UNPROVISIONED' : 'FAIL', bRes.ok ? 'no cdylib artifacts built locally' : bRes.errors.join('; ')));
        }
      });

      // Rust checks (inproc has core/generated/spina_defaults.rs; daemon uses Go defaults_gen.go)
      for (const rel of [...(!isDaemon ? ['core/generated/spina_defaults.rs'] : []), 'linux/generated/spina_defaults.rs', ...(isAdaptive ? ['linux/generated/spina_adaptive.rs'] : [])]) reqCheck(rel, 'rustc-host', (rs) => {
        if (tools.rustc.status !== 'FOUND') { cells.push(cell(prof.id, rel, 'rustc-host', 'UNPROVISIONED', 'rustc absent')); return; }
        const r = execSafe('rustc', ['--crate-type', 'lib', '--edition', '2021', '-D', 'warnings', '-o', path.join(outDir, `${path.basename(rel, '.rs')}.rlib`), rs]);
        cells.push(cell(prof.id, rel, 'rustc-host', r.ok ? 'PASS' : 'FAIL', r.ok ? '' : (r.stderr || r.stdout)));
      });
      if (isRt) reqCheck('core-rt/src/lib.rs', 'rustc-host', (rt) => {
        if (tools.rustc.status !== 'FOUND') {
          cells.push(cell(prof.id, 'core-rt/src/lib.rs', 'rustc-host', 'UNPROVISIONED', 'rustc absent'));
          cells.push(cell(prof.id, 'core-rt/src/lib.rs', 'rustc-wasm32', 'UNPROVISIONED', 'rustc absent'));
          return;
        }
        const rHost = execSafe('rustc', ['--crate-type', 'lib', '--edition', '2021', '-D', 'warnings', '-o', path.join(outDir, 'core_rt.rlib'), rt]);
        cells.push(cell(prof.id, 'core-rt/src/lib.rs', 'rustc-host', rHost.ok ? 'PASS' : 'FAIL', rHost.ok ? '' : (rHost.stderr || rHost.stdout)));
        if (tools.wasm32_target.status === 'FOUND') {
          const rWasm = execSafe('rustc', ['--crate-type', 'lib', '--edition', '2021', '--target', 'wasm32-unknown-unknown', '-D', 'warnings', '-o', path.join(outDir, 'core_rt.wasm.rlib'), rt]);
          cells.push(cell(prof.id, 'core-rt/src/lib.rs', 'rustc-wasm32', rWasm.ok ? 'PASS' : 'FAIL', rWasm.ok ? '' : (rWasm.stderr || rWasm.stdout)));
        } else cells.push(cell(prof.id, 'core-rt/src/lib.rs', 'rustc-wasm32', 'UNPROVISIONED', 'wasm32-unknown-unknown target absent'));
      });

      // Swift (explicit macOS target/SDK + iOS SDK)
      const swiftFiles = ['SpinaTokens.generated.swift', 'SpinaDefaults.generated.swift', ...(isCabi ? ['SpinaKernelBridge.generated.swift'] : []), ...(isAdaptive ? ['SpinaAdaptive.generated.swift'] : [])].map((f) => path.join(appDir, 'apple/Generated', f));
      const badSwift = swiftFiles.filter((f) => !fs.existsSync(f) || fs.statSync(f).size === 0);
      if (isAdaptive && badSwift.length === 0) { const sc = path.join(outDir, 'AdaptiveConsumer.swift'); fs.writeFileSync(sc, 'import CoreGraphics\npublic let _l = SpinaAdaptive.classify(widthPt: 840, heightPt: 1100, posture: .tabletop)\n'); swiftFiles.push(sc); }
      if (badSwift.length > 0) cells.push(cell(prof.id, 'apple/Generated/*.swift', 'swiftc-macos', 'FAIL', `missing or empty: ${badSwift.map((f) => path.basename(f)).join(', ')}`));
      else if (tools.swiftc.status !== 'FOUND') {
        cells.push(cell(prof.id, 'apple/Generated/*.swift', 'swiftc-macos', 'UNPROVISIONED', 'swiftc absent'));
        cells.push(cell(prof.id, 'apple/Generated/*.swift', 'swiftc-ios', 'UNPROVISIONED', 'swiftc absent'));
      } else {
        const macLabel = tools.macos_sdk.status === 'FOUND' ? 'swiftc-macos' : 'swiftc-host';
        const macArgs = tools.macos_sdk.status === 'FOUND' ? ['-typecheck', '-warnings-as-errors', '-target', `${process.arch === 'arm64' ? 'arm64' : 'x86_64'}-apple-macos14.0`, '-sdk', tools.macos_sdk.path, ...swiftFiles] : ['-typecheck', '-warnings-as-errors', ...swiftFiles];
        const rm = execSafe('swiftc', macArgs, { timeout: 45000 });
        cells.push(cell(prof.id, 'apple/Generated/*.swift', macLabel, rm.ok ? 'PASS' : 'FAIL', rm.ok ? '' : (rm.stderr || rm.stdout)));
        if (tools.ios_sdk.status === 'FOUND') {
          const ri = execSafe('swiftc', ['-typecheck', '-warnings-as-errors', '-target', 'arm64-apple-ios18.0', '-sdk', tools.ios_sdk.path, ...swiftFiles], { timeout: 45000 });
          cells.push(cell(prof.id, 'apple/Generated/*.swift', 'swiftc-ios', ri.ok ? 'PASS' : 'FAIL', ri.ok ? '' : (ri.stderr || ri.stdout)));
        } else cells.push(cell(prof.id, 'apple/Generated/*.swift', 'swiftc-ios', 'UNPROVISIONED', 'iOS SDK absent'));
      }

      // xcstringstool compile
      reqCheck('apple/Generated/Localizable.xcstrings', 'xcstringstool', (xcs) => {
        if (tools.xcstringstool.status !== 'FOUND') { cells.push(cell(prof.id, 'apple/Generated/Localizable.xcstrings', 'xcstringstool', 'UNPROVISIONED', 'xcstringstool absent')); return; }
        const xcsOut = path.join(outDir, 'xcs');
        fs.mkdirSync(xcsOut, { recursive: true });
        const rx = execSafe('xcrun', ['xcstringstool', 'compile', '--output-directory', xcsOut, xcs], { timeout: 30000 });
        const ok = rx.ok && fs.existsSync(path.join(xcsOut, 'en.lproj', 'Localizable.strings'));
        cells.push(cell(prof.id, 'apple/Generated/Localizable.xcstrings', 'xcstringstool', ok ? 'PASS' : 'FAIL', ok ? '' : (rx.stderr || rx.stdout || 'missing en.lproj/Localizable.strings')));
      });

      // Go daemon vet + build
      if (isDaemon) {
        reqCheck('daemon/internal/generated/defaults_gen.go', 'go-defaults', () => {});
        reqCheck('daemon/go.mod', 'go-vet-build', () => {
        if (tools.go.status !== 'FOUND') { cells.push(cell(prof.id, 'daemon/...', 'go-vet-build', 'UNPROVISIONED', 'go absent')); return; }
        const envGo = cleanGitEnv({ GOWORK: 'off' });
        const rv = execSafe('go', ['vet', './...'], { cwd: path.join(appDir, 'daemon'), env: envGo, timeout: 45000 });
        const rb = execSafe('go', ['build', './...'], { cwd: path.join(appDir, 'daemon'), env: envGo, timeout: 45000 });
        cells.push(cell(prof.id, 'daemon/...', 'go-vet-build', rv.ok && rb.ok ? 'PASS' : 'FAIL', rv.ok && rb.ok ? '' : ((rv.stderr || '') + (rb.stderr || ''))));
      });
      }

      // .NET C# offline build
      const csFiles = ['SpinaDefaults.g.cs', ...(isCabi ? ['SpinaKernelBridge.g.cs'] : []), ...(isAdaptive ? ['SpinaAdaptive.generated.cs'] : [])].map((f) => path.join(appDir, 'windows/Generated', f));
      const badCs = csFiles.filter((f) => !fs.existsSync(f) || fs.statSync(f).size === 0);
      if (isAdaptive && badCs.length === 0) { const cc = path.join(outDir, 'AdaptiveConsumer.cs'); fs.writeFileSync(cc, 'using Spina.Generated;\npublic static class AdaptiveConsumer { public static int P => SpinaAdaptive.Classify(840, 1100, SpinaPosture.Tabletop).EffectivePaneCount; }\n'); csFiles.push(cc); }
      if (badCs.length > 0) cells.push(cell(prof.id, 'windows/Generated/*.cs', 'dotnet-props', 'FAIL', `missing or empty .cs file(s): ${badCs.map((f) => path.basename(f)).join(', ')}`));
      else if (tools.dotnet.status !== 'FOUND') cells.push(cell(prof.id, 'windows/Generated/*.cs', 'dotnet-props', 'UNPROVISIONED', 'dotnet absent'));
      else {
        const propsPath = path.join(appDir, 'windows/Generated/SpinaKernelBridge.props');
        const hasProps = fs.existsSync(propsPath);
        if (hasProps) { const rp = runDotnetCheck(outDir, csFiles, propsPath, false); cells.push(cell(prof.id, 'windows/Generated/*.cs', 'dotnet-props', rp.ok ? 'PASS' : 'FAIL', rp.ok ? '' : (rp.stdout || rp.stderr))); }
        else {
          const rs = runDotnetCheck(outDir, csFiles, null, false);
          cells.push(cell(prof.id, 'windows/Generated/*.cs', 'dotnet-no-unsafe', rs.ok ? 'PASS' : 'FAIL', rs.ok ? '' : (rs.stdout || rs.stderr)));
          const ru = runDotnetCheck(outDir, csFiles, null, true);
          cells.push(cell(prof.id, 'windows/Generated/*.cs', 'dotnet-with-unsafe', ru.ok ? 'PASS' : 'FAIL', ru.ok ? '' : (ru.stdout || ru.stderr)));
        }
      }

      // TypeScript strict --noEmit (zero DOM lib)
      const tsReq = ['web/generated/spina-defaults.generated.ts', ...(isCabi ? ['web/generated/spina-kernel-bridge.generated.ts'] : []), ...(isAdaptive ? ['web/generated/spina-adaptive.generated.ts'] : []), ...(isRt ? ['web/src/spina-audio-worklet.ts'] : [])];
      const tsFiles = tsReq.map((r) => path.join(appDir, r));
      if (tsFiles.some((f) => !fs.existsSync(f) || fs.statSync(f).size === 0)) cells.push(cell(prof.id, 'web/**/*.ts', 'tsc-strict-nodom', 'FAIL', 'missing or empty required web TypeScript file(s)'));
      else if (tools.tsc.status !== 'FOUND') cells.push(cell(prof.id, 'web/**/*.ts', 'tsc-strict-nodom', 'UNPROVISIONED', 'tsc absent'));
      else {
        if (isAdaptive) { const tc = path.join(outDir, 'adaptive_consumer.ts'); fs.writeFileSync(tc, `import { classifyAdaptive } from ${JSON.stringify(path.join(appDir, 'web/generated/spina-adaptive.generated'))};\nexport const _p: number = classifyAdaptive(840, 1100, 'tabletop').effectivePaneCount;\n`); tsFiles.push(tc); }
        const rt = execSafe('tsc', ['--noEmit', '--strict', '--target', 'ES2022', '--module', 'ESNext', '--lib', 'ES2022', ...tsFiles], { timeout: 30000 });
        cells.push(cell(prof.id, 'web/**/*.ts', 'tsc-strict-nodom', rt.ok ? 'PASS' : 'FAIL', rt.ok ? '' : (rt.stdout || rt.stderr)));
      }

      reqCheck('web/generated/i18n.generated.json', 'json-strict', (webI18n) => {
        try { const raw = fs.readFileSync(webI18n, 'utf8'); const dup = findDuplicateJsonKey(raw); if (dup !== null) throw new Error(`duplicate JSON key "${dup}"`); JSON.parse(raw); cells.push(cell(prof.id, 'web/generated/i18n.generated.json', 'json-strict', 'PASS')); }
        catch (err) { cells.push(cell(prof.id, 'web/generated/i18n.generated.json', 'json-strict', 'FAIL', err.message)); }
      });
      reqCheck('web/generated/spina-tokens.generated.css', 'css-tokenizer', (webCss) => {
        const err = validateCssSyntax(fs.readFileSync(webCss, 'utf8'));
        cells.push(cell(prof.id, 'web/generated/spina-tokens.generated.css', 'css-tokenizer', err ? 'FAIL' : 'SYNTAX_ONLY', err ?? 'syntax balanced (no CSSOM engine)'));
      });
      if (isAdaptive) reqCheck('web/generated/spina-adaptive.generated.css', 'css-tokenizer', (webCss) => {
        const err = validateCssSyntax(fs.readFileSync(webCss, 'utf8'));
        cells.push(cell(prof.id, 'web/generated/spina-adaptive.generated.css', 'css-tokenizer', err ? 'FAIL' : 'SYNTAX_ONLY', err ?? 'syntax balanced (no CSSOM engine)'));
      });

      // Gettext PO
      reqCheck('linux/generated/po/en.po', 'msgfmt-check', () => {
        reqCheck('linux/generated/po/zh-Hans.po', 'msgfmt-check', () => {
          if (tools.msgfmt.status !== 'FOUND') { cells.push(cell(prof.id, 'linux/generated/po/*.po', 'msgfmt-check', 'UNPROVISIONED', 'msgfmt absent')); return; }
          for (const pf of ['en.po', 'zh-Hans.po']) {
            const moOut = path.join(outDir, `${pf}.mo`);
            const rm = execSafe('msgfmt', ['--check', '-o', moOut, path.join(appDir, 'linux/generated/po', pf)]);
            const warns = rm.stderr.split(/\r?\n/).filter((l) => /warning:/i.test(l));
            const ok = rm.ok && fs.existsSync(moOut) && fs.statSync(moOut).size > 0 && warns.length === 0;
            cells.push(cell(prof.id, `linux/generated/po/${pf}`, 'msgfmt-check', ok ? 'PASS' : 'FAIL', ok ? '' : (rm.stderr || 'empty .mo or msgfmt warnings'), warns));
          }
        });
      });

      // XML syntax checks
      for (const rel of ['android/generated/res/values/strings.xml', 'android/generated/res/values-b+zh+Hans/strings.xml', 'windows/Generated/Strings/en-US/Resources.resw', 'windows/Generated/SpinaTokens.generated.xaml']) {
        reqCheck(rel, 'xmllint', (xp) => {
          if (tools.xmllint.status !== 'FOUND') { cells.push(cell(prof.id, rel, 'xmllint', 'UNPROVISIONED', 'xmllint absent')); return; }
          const rx = execSafe('xmllint', ['--noout', xp]);
          cells.push(cell(prof.id, rel, 'xmllint', rx.ok ? 'SYNTAX_ONLY' : 'FAIL', rx.ok ? 'XML well-formed (aapt2/XAML compiler absent)' : rx.stderr));
        });
      }

      verifyHarmonyParityAndSyntax(appDir, outDir, tools, prof.id, cells, isCabi, isAdaptive);
      const ktFiles = ['SpinaTokens.generated.kt', 'SpinaDefaults.generated.kt', ...(isCabi ? ['SpinaKernelBridge.generated.kt'] : []), ...(isAdaptive ? ['SpinaAdaptive.generated.kt'] : [])].map((f) => path.join(appDir, 'android/generated', f));
      const ktMiss = ktFiles.filter((f) => !fs.existsSync(f) || fs.statSync(f).size === 0);
      if (ktMiss.length > 0) cells.push(cell(prof.id, 'android/generated/*.kt', 'kotlinc', 'FAIL', `missing or empty: ${ktMiss.map((f) => path.basename(f)).join(', ')}`));
      else if (tools.kotlinc.status === 'FOUND') {
        const rk = execSafe('kotlinc', ['-d', path.join(outDir, 'kt.jar'), ...ktFiles], { timeout: 45000 });
        cells.push(cell(prof.id, 'android/generated/*.kt', 'kotlinc', rk.ok ? 'PASS' : 'FAIL', rk.ok ? '' : (rk.stderr || rk.stdout)));
      } else cells.push(cell(prof.id, 'android/generated/*.kt', 'kotlinc', 'UNPROVISIONED', 'kotlinc not installed locally'));
      if (tools.aapt2.status === 'FOUND' && tools.aapt2.path) {
        const ra = execSafe(tools.aapt2.path, ['compile', '--dir', path.join(appDir, 'android/generated/res'), '-o', path.join(outDir, 'res.zip')], { timeout: 30000 });
        cells.push(cell(prof.id, 'android/generated/res', 'aapt2', ra.ok ? 'PASS' : 'FAIL', ra.ok ? '' : (ra.stderr || ra.stdout)));
      } else cells.push(cell(prof.id, 'android/generated/res', 'aapt2', 'UNPROVISIONED', 'Android SDK aapt2 not installed locally'));
      cells.push(cell(prof.id, 'windows/Generated/SpinaTokens.generated.xaml', 'winui3-xaml', 'UNPROVISIONED', tools.winui3_xaml.status === 'FOUND' ? 'WinUI XAML compiler detected; XAML AppHost project required' : 'WinUI 3 XAML compiler absent on macOS'));

      reqCheck('linux/generated/spina-tokens.generated.css', 'gtk4-css-parser', (gtkPath) => {
        gtkEntries.push({ profile: prof.id, artifact: 'linux/generated/spina-tokens.generated.css', css: fs.readFileSync(gtkPath, 'utf8') });
      });
      if (isAdaptive) reqCheck('linux/generated/spina-adaptive.generated.css', 'gtk4-css-parser', (gtkPath) => {
        gtkEntries.push({ profile: prof.id, artifact: 'linux/generated/spina-adaptive.generated.css', css: fs.readFileSync(gtkPath, 'utf8') });
      });
    }

    const gtkCache = new Map();
    for (const ent of gtkEntries) {
      const key = sha256Text(ent.css);
      let res = gtkCache.get(key);
      if (!res) {
        if (remoteLinux) res = runRemoteGtk4Probe(ent.css);
        else if (tools.gtk4_local.status === 'FOUND') res = runGtk4ProbeLocal(ent.css, root, key.slice(0, 8));
        else res = { status: 'UNPROVISIONED', detail: 'Pass --remote-linux to parse via ssh:linux_avx2 GTK4' };
        gtkCache.set(key, res);
      }
      const finalStatus = requireGtk4 && res.status !== 'PASS' ? 'FAIL' : res.status;
      const finalDetail = requireGtk4 && res.status !== 'PASS' ? `GTK4 required (--require-gtk4): ${res.detail || res.status}` : res.detail;
      cells.push(cell(ent.profile, ent.artifact, remoteLinux ? 'ssh:linux_avx2 gtk4' : 'gtk4-css-parser', finalStatus, finalDetail));
    }
    if (requireGtk4 && gtkEntries.length === 0) {
      cells.push(cell('all', 'linux/generated/spina-tokens.generated.css', 'gtk4-css-parser', 'FAIL', 'GTK4 required (--require-gtk4) but no CSS probes executed'));
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }

  const counts = {
    total: cells.length,
    pass: cells.filter((c) => c.status === 'PASS').length,
    syntax_only: cells.filter((c) => c.status === 'SYNTAX_ONLY').length,
    fail: cells.filter((c) => c.status === 'FAIL').length,
    unprovisioned: cells.filter((c) => c.status === 'UNPROVISIONED').length,
  };
  return {
    layer: 1,
    name: 'Real-Compiler Matrix',
    status: counts.fail > 0 ? 'FAIL' : (counts.unprovisioned > 0 ? 'UNPROVISIONED' : 'PASS'),
    counts,
    cells,
    duration_ms: Math.round(performance.now() - t0),
  };
}
