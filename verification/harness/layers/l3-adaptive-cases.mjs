/**
 * Adaptive red-team attack/control handlers (A37–A44, FP13–FP16) for Layer 3.
 * Split from l3-redteam.mjs so every harness file stays well under 400 LOC.
 */

import fs from 'node:fs';
import path from 'node:path';
import { defaultAdaptiveDoc } from '../../../src/adaptive.mjs';
import { checkAdaptive } from '../../../src/check-adaptive.mjs';
import { loadSpinaConfig } from '../../../src/config.mjs';
import { runGen } from '../../../src/gen.mjs';

export function runAdaptiveAttack(id, root, { initTmp, wf }) {
  if (id === 'A37') {
    const d = initTmp(root, id, { platforms: ['macos', 'ios'], adaptive: true });
    const cfg = loadSpinaConfig(d).config;
    const cases = [
      'let x = UIDevice.current.userInterfaceIdiom\n',
      'let x = UIScreen.main.bounds.width\n',
      'let x = UIDevice.current.model\n',
    ];
    return cases.every((src, i) => {
      wf(d, `apple/Sources/Bad${i}.swift`, src);
      const ok = !checkAdaptive(d, cfg).ok;
      fs.rmSync(path.join(d, `apple/Sources/Bad${i}.swift`));
      return ok;
    });
  }
  if (id === 'A38') {
    const d = initTmp(root, id, { platforms: ['android'], adaptive: true });
    const cfg = loadSpinaConfig(d).config;
    const cases = [
      'val m = resources.configuration.screenLayout and SCREENLAYOUT_SIZE_MASK\n',
      'val isTablet = Build.MODEL.contains("Fold")\n',
      'val w = resources.displayMetrics.widthPixels\n',
    ];
    return cases.every((src, i) => {
      wf(d, `android/src/Bad${i}.kt`, src);
      const ok = !checkAdaptive(d, cfg).ok;
      fs.rmSync(path.join(d, `android/src/Bad${i}.kt`));
      return ok;
    });
  }
  if (id === 'A39') {
    const d = initTmp(root, id, { platforms: ['harmony'], adaptive: true });
    const cfg = loadSpinaConfig(d).config;
    wf(d, 'harmony/entry/src/main/ets/Bad0.ets', 'export const t = deviceInfo.deviceType;\n');
    const r0 = !checkAdaptive(d, cfg).ok;
    fs.rmSync(path.join(d, 'harmony/entry/src/main/ets/Bad0.ets'));
    wf(d, 'harmony/entry/src/main/ets/Bad1.ets', 'export const w = display.getDefaultDisplaySync().width;\n');
    return r0 && !checkAdaptive(d, cfg).ok;
  }
  if (id === 'A40') {
    const d = initTmp(root, id, { platforms: ['web'], adaptive: true });
    const cfg = loadSpinaConfig(d).config;
    const cases = [
      'export const ua = navigator.userAgent;\n',
      'export const ua = navigator["user" + "Agent"];\n',
      'export const sw = window.screen.width;\n',
    ];
    return cases.every((src, i) => {
      wf(d, `web/src/bad${i}.ts`, src);
      const ok = !checkAdaptive(d, cfg).ok;
      fs.rmSync(path.join(d, `web/src/bad${i}.ts`));
      return ok;
    });
  }
  if (id === 'A41') {
    const d = initTmp(root, id, { platforms: ['windows'], adaptive: true });
    const cfg = loadSpinaConfig(d).config;
    wf(d, 'windows/Bad0.cs', 'class B { string f = AnalyticsInfo.VersionInfo.DeviceFamily; }\n');
    const r0 = !checkAdaptive(d, cfg).ok;
    fs.rmSync(path.join(d, 'windows/Bad0.cs'));
    wf(d, 'windows/Bad1.cs', 'class B { object s = SystemInformation.PrimaryMonitorSize; }\n');
    return r0 && !checkAdaptive(d, cfg).ok;
  }
  if (id === 'A42') {
    const d = initTmp(root, id, { platforms: ['linux'], adaptive: true });
    const cfg = loadSpinaConfig(d).config;
    const cases = [
      ['linux/src/bad0.c', 'void f() { gdk_monitor_get_geometry(0, 0); }\n'],
      ['linux/src/bad1.rs', 'fn f() { monitor.geometry(); }\n'],
      ['linux/src/bad2.rs', 'fn f() { let _ = std::fs::read_to_string("/etc/machine-info"); }\n'],
    ];
    return cases.every(([rel, src]) => {
      wf(d, rel, src);
      const ok = !checkAdaptive(d, cfg).ok;
      fs.rmSync(path.join(d, rel));
      return ok;
    });
  }
  if (id === 'A43') {
    const d = initTmp(root, id, { platforms: ['macos'], adaptive: true });
    const badDocs = [
      (() => { const x = defaultAdaptiveDoc(['macos']); x.tiers[1].max_width = 599; return x; })(),
      (() => { const x = defaultAdaptiveDoc(['macos']); x.tiers[1].max_width = 601; return x; })(),
      (() => { const x = defaultAdaptiveDoc(['macos']); x.tiers[2].min_width = 375; return x; })(),
      (() => { const x = defaultAdaptiveDoc(['macos']); x.tiers[0].min_width = 1; return x; })(),
    ];
    return badDocs.every((doc) => {
      wf(d, 'contracts/adaptive.json', JSON.stringify(doc));
      return !runGen(d).ok;
    });
  }
  if (id === 'A44') {
    const d = initTmp(root, id, { platforms: ['macos'], adaptive: true });
    const inj = defaultAdaptiveDoc(['macos']);
    inj.tiers[1].nav_pattern = 'split_view_two_pane"; system("id"); //';
    wf(d, 'contracts/adaptive.json', JSON.stringify(inj));
    const r1 = !runGen(d).ok;
    const dup = JSON.stringify(defaultAdaptiveDoc(['macos'])).replace('"schema_version":1', '"schema_version":1,"schema_version":1');
    wf(d, 'contracts/adaptive.json', dup);
    const r2 = !runGen(d).ok;
    return r1 && r2;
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
    wf(d, 'web/src/clean.ts', 'export const screenReaderActive = true;\nexport const userAgentHeader = "x";\nexport const obs = typeof ResizeObserver;\nexport const mm = typeof matchMedia;\n');
    wf(d, 'linux/src/clean.rs', 'pub fn f() { /* gdk_monitor_get_geometry */ let _ = "AdwBreakpoint"; }\n');
    wf(d, 'windows/Clean.cs', 'class C { /* AnalyticsInfo.VersionInfo.DeviceFamily */ void AdaptiveTrigger() {} }\n');
    return checkAdaptive(d, loadSpinaConfig(d).config).ok;
  }
  return null;
}
