/**
 * Adaptive red-team attack/control handlers (A37–A44, FP13–FP16) for Layer 3.
 * Split from l3-redteam.mjs so every harness file stays well under 400 LOC.
 */

import fs from 'node:fs';
import path from 'node:path';
import { defaultAdaptiveDoc } from '../../../src/invariants/adaptive.mjs';
import { checkAdaptive } from '../../../src/invariants/check-adaptive.mjs';
import { loadSpinaConfig } from '../../../src/kernel/config.mjs';
import { runGen } from '../../../src/emitters/gen.mjs';

function assertAttackMatches(d, cfg, rel, surface, src) {
  const full = path.join(d, rel);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, src);
  try {
    const r = checkAdaptive(d, cfg);
    return !r.ok && r.findings.some((f) => f.file === rel && f.surface === surface);
  } finally {
    fs.rmSync(full, { force: true });
  }
}

function assertCleanBaseline(d, cfg, label) {
  const r = checkAdaptive(d, cfg);
  if (!r.ok) throw new Error(`${label} baseline was not clean: ${r.errors.join('; ')}`);
}

export function runAdaptiveAttack(id, root, { initTmp, wf }) {
  if (id === 'A37') {
    const d = initTmp(root, id, { platforms: ['macos', 'ios'], adaptive: true });
    const cfg = loadSpinaConfig(d).config;
    assertCleanBaseline(d, cfg, id);
    const cases = [
      'let x = UIDevice.current.userInterfaceIdiom\n',
      'let x = UIScreen.main.bounds.width\n',
      'let x = UIDevice.current.model\n',
    ];
    return cases.every((src, i) => assertAttackMatches(d, cfg, `apple/Sources/Bad${i}.swift`, 'apple', src));
  }
  if (id === 'A38') {
    const d = initTmp(root, id, { platforms: ['android'], adaptive: true });
    const cfg = loadSpinaConfig(d).config;
    assertCleanBaseline(d, cfg, id);
    const cases = [
      'val m = resources.configuration.screenLayout and SCREENLAYOUT_SIZE_MASK\n',
      'if (Build.MODEL.contains("Fold")) showTwoPanes()\n',
      'val w = resources.displayMetrics.widthPixels\n',
    ];
    return cases.every((src, i) => assertAttackMatches(d, cfg, `android/src/Bad${i}.kt`, 'android', src));
  }
  if (id === 'A39') {
    const d = initTmp(root, id, { platforms: ['harmony'], adaptive: true });
    const cfg = loadSpinaConfig(d).config;
    assertCleanBaseline(d, cfg, id);
    return assertAttackMatches(d, cfg, 'harmony/entry/src/main/ets/Bad0.ets', 'harmony', 'export const t = deviceInfo.deviceType;\n')
      && assertAttackMatches(d, cfg, 'harmony/entry/src/main/ets/Bad1.ets', 'harmony', 'export const w = display.getDefaultDisplaySync().width;\n');
  }
  if (id === 'A40') {
    const d = initTmp(root, id, { platforms: ['web'], adaptive: true });
    const cfg = loadSpinaConfig(d).config;
    assertCleanBaseline(d, cfg, id);
    const cases = [
      'export const ua = navigator?.userAgent;\n',
      'export const ua = navigator["user" + \'Agent\'];\n',
      'export const sw = window.screen.width;\n',
    ];
    return cases.every((src, i) => assertAttackMatches(d, cfg, `web/src/bad${i}.ts`, 'web', src));
  }
  if (id === 'A41') {
    const d = initTmp(root, id, { platforms: ['windows'], adaptive: true });
    const cfg = loadSpinaConfig(d).config;
    assertCleanBaseline(d, cfg, id);
    return assertAttackMatches(d, cfg, 'windows/Bad0.cs', 'windows', 'class B { string f = AnalyticsInfo.VersionInfo.DeviceFamily; }\n')
      && assertAttackMatches(d, cfg, 'windows/Bad1.cs', 'windows', 'class B { object s = SystemInformation.PrimaryMonitorSize; }\n');
  }
  if (id === 'A42') {
    const d = initTmp(root, id, { platforms: ['linux'], adaptive: true });
    const cfg = loadSpinaConfig(d).config;
    assertCleanBaseline(d, cfg, id);
    const cases = [
      ['linux/src/bad0.c', 'void f() { gdk_monitor_get_geometry(0, 0); }\n'],
      ['linux/src/bad1.rs', 'fn f(monitor: &\'static Monitor) { monitor.geometry(); }\n'],
      ['linux/src/bad2.rs', 'fn f() { let _ = std::fs::read_to_string("/etc/machine-info"); }\n'],
    ];
    return cases.every(([rel, src]) => assertAttackMatches(d, cfg, rel, 'linux', src));
  }
  if (id === 'A43') {
    const d = initTmp(root, id, { platforms: ['macos'], adaptive: true });
    if (!runGen(d).ok) throw new Error('A43 baseline gen failed');
    const checks = [
      [(() => { const x = defaultAdaptiveDoc(['macos']); x.tiers[1].max_width = 599; return x; })(), /gap\/overlap/i],
      [(() => { const x = defaultAdaptiveDoc(['macos']); x.tiers[1].max_width = 601; return x; })(), /gap\/overlap/i],
      [(() => { const x = defaultAdaptiveDoc(['macos']); x.tiers[2].min_width = 375; return x; })(), /strictly monotonic/i],
      [(() => { const x = defaultAdaptiveDoc(['macos']); x.tiers[0].min_width = 1; return x; })(), /cover\.min_width must be 0/i],
    ];
    return checks.every(([doc, re]) => {
      wf(d, 'contracts/adaptive.json', JSON.stringify(doc));
      const r = runGen(d);
      return !r.ok && r.errors.some((e) => re.test(e));
    });
  }
  if (id === 'A44') {
    const d = initTmp(root, id, { platforms: ['macos'], adaptive: true });
    if (!runGen(d).ok) throw new Error('A44 baseline gen failed');
    const inj = defaultAdaptiveDoc(['macos']);
    inj.tiers[1].nav_pattern = 'split_view_two_pane"; system("id"); //';
    wf(d, 'contracts/adaptive.json', JSON.stringify(inj));
    const r1 = runGen(d);
    const dup = JSON.stringify(defaultAdaptiveDoc(['macos'])).replace('"schema_version":1', '"schema_version":1,"schema_version":1');
    wf(d, 'contracts/adaptive.json', dup);
    const r2 = runGen(d);
    return !r1.ok && r1.errors.some((e) => /invalid nav_pattern/i.test(e))
      && !r2.ok && r2.errors.some((e) => /duplicate JSON key/i.test(e));
  }
  return null;
}

export function runAdaptiveControl(id, root, { initTmp, wf }) {
  if (id === 'FP13') {
    const d = initTmp(root, id, { platforms: ['macos', 'ios'], adaptive: true });
    wf(d, 'apple/Sources/Clean.swift', '// UIDevice.current.userInterfaceIdiom\nlet doc = "UIScreen.main.bounds"\nfunc f(horizontalSizeClass: Int) { _ = GeometryReader { _ in 0 } }\n');
    return checkAdaptive(d, loadSpinaConfig(d).config).ok;
  }
  if (id === 'FP14') {
    const d = initTmp(root, id, { platforms: ['android'], adaptive: true });
    wf(d, 'android/src/Clean.kt', 'fun f() { val a = currentWindowAdaptiveInfo(); val b = WindowSizeClass; val c = FoldingFeature }\n');
    return checkAdaptive(d, loadSpinaConfig(d).config).ok;
  }
  if (id === 'FP15') {
    const d = initTmp(root, id, { platforms: ['harmony'], adaptive: true });
    wf(d, 'harmony/entry/src/main/ets/Clean.ets', 'export function f() { display.getFoldStatus(); display.on("foldStatusChange", () => {}); GridRow(); }\n');
    return checkAdaptive(d, loadSpinaConfig(d).config).ok;
  }
  if (id === 'FP16') {
    const d = initTmp(root, id, { platforms: ['web', 'linux', 'windows'], adaptive: true });
    wf(d, 'web/src/clean.ts', 'export const screenReaderActive = true;\nexport const userAgentHeader = "x";\nexport const example = \'navigator["user" + "Agent"]\';\nexport const obs = typeof ResizeObserver;\nexport const mm = typeof matchMedia;\n');
    wf(d, 'linux/src/clean.rs', 'pub const HELP: &str = "Run hostnamectl for details";\npub fn f() { /* gdk_monitor_get_geometry */ let _ = "AdwBreakpoint"; }\n');
    wf(d, 'windows/Clean.cs', 'class C { /* AnalyticsInfo.VersionInfo.DeviceFamily */ void AdaptiveTrigger() {} }\n');
    return checkAdaptive(d, loadSpinaConfig(d).config).ok;
  }
  return null;
}
