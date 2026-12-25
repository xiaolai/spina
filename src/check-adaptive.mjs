/**
 * Invariant #6: INV_ADAPTIVE_NO_DEVICE_HARDCODE.
 * Comment- and string-aware detector across all 6 UI surfaces reusing `src/lexer.mjs`.
 * When `config.adaptive.enabled === false`, returns NOT_APPLICABLE (`skipped_reason`).
 */

import fs from 'node:fs';
import path from 'node:path';
import { resolvePaths } from './constants.mjs';
import { inventoryRepo } from './hash.mjs';
import { foldStrConcat, langForPath, maskStrings, stripComments } from './lexer.mjs';

const SHELL_PREFIXES = ['apple/', 'macos/', 'ios/', 'android/', 'harmony/', 'windows/', 'linux/', 'web/', 'clients/'];
const GENERATED_RE = /(?:^|\/)[Gg]enerated\//;
// Case-insensitive directory matching, case-sensitive filename suffix (excludes android/src/test/..., keeps Latest.swift / Contest.kt).
const TEST_DIR_RE = /(?:^|\/)(?:tests?|__tests__)\//i;
const TEST_FILE_RE = /(?:\.(?:test|spec)\.[cm]?[jt]sx?|(?:Tests?|Test)\.(?:swift|kt|java|cs)|_test\.go)$/;

/** Rattle tag 6: 0=ALLOW, 1=BLOCK_DEVICE_HARDCODE, 2=COMMENT_STR, 3=TEST, 4=ADAPTIVE_OR_GEN */
export function decideAdaptiveGuard(inCommentOrString, isTestFixture, isGenerated, isAdaptiveApi, isDeviceHardcode) {
  if (inCommentOrString === 1) return 2;
  if (isTestFixture === 1) return 3;
  if (isGenerated === 1) return 4;
  if (isDeviceHardcode === 1) return 1;
  if (isAdaptiveApi === 1) return 4;
  return 0;
}

const SURFACE_RULES = {
  apple: {
    ext: /\.(?:swift|m|mm)$/,
    hardcodeCode: [
      /\bUIDevice\.current\.userInterfaceIdiom\b/,
      /\bUIDevice\.current\.model\b/,
      /\bUIScreen\.main\.(?:bounds|nativeBounds)\b/,
      /\buserInterfaceIdiom\s*(?:==|!=)\s*\.(?:pad|phone)\b/,
      /\b(?:sysctlbyname|utsname\b[\s\S]{0,80}\bmachine)\b[\s\S]{0,120}\b(?:isPad|isIPad|isIPhone|isTablet|iPad|iPhone)\b/,
    ],
    hardcodeFolded: [
      /\bNSClassFromString\s*\(\s*["']UIDevice["']\s*\)/,
    ],
    adaptiveApi: /\b(?:horizontalSizeClass|verticalSizeClass|GeometryReader|onGeometryChange|NavigationSplitView|SpinaAdaptive\.classify)\b/,
  },
  android: {
    ext: /\.(?:kt|java)$/,
    hardcodeCode: [
      /\bSCREENLAYOUT_SIZE_(?:MASK|SMALL|NORMAL|LARGE|XLARGE)\b/,
      /\bresources\s*\??\.\s*displayMetrics\s*\??\.\s*(?:widthPixels|heightPixels)\b/,
      /\bwindowManager\s*\??\.\s*defaultDisplay\b/,
      /\bBuild\.(?:MODEL|DEVICE|PRODUCT|MANUFACTURER)\b/,
      /\b(?:isTablet|isPhone|isFoldable)\b[^\n;]*\bscreenLayout\b/,
    ],
    hardcodeFolded: [],
    adaptiveApi: /\b(?:WindowSizeClass|currentWindowAdaptiveInfo|FoldingFeature|WindowLayoutInfo|WindowMetricsCalculator|NavigationSuiteScaffold|ListDetailPaneScaffold|SpinaAdaptive\.classify)\b/,
  },
  harmony: {
    ext: /\.(?:ets|ts)$/,
    hardcodeCode: [
      /\bdeviceInfo\.deviceType\b/,
      /\bgetDefaultDisplaySync\s*\(\s*\)\s*\.\s*(?:width|height)\b/,
      /\b(?:isTablet|isPhone|isFoldableDevice)\b[^\n;]*\b(?:deviceInfo|productModel)\b/,
    ],
    hardcodeFolded: [
      /\bdeviceInfo(?:\?\.)?\s*\[\s*["']deviceType["']\s*\]/,
    ],
    adaptiveApi: /\b(?:display\.getFoldStatus|getFoldCreaseRegion|foldStatusChange|GridRow|NavigationMode\.Auto|mediaquery\.matchMediaSync|classifyAdaptive)\b/,
  },
  windows: {
    ext: /\.cs$/,
    hardcodeCode: [
      /\bAnalyticsInfo\.VersionInfo\.DeviceFamily\b/,
      /\bUIViewSettings\.GetForCurrentView\s*\(\s*\)\s*\.\s*UserInteractionMode\b/,
      /\bSystemInformation\.(?:PrimaryMonitorSize|VirtualScreen)\b/,
      /\bScreen\.PrimaryScreen\b/,
    ],
    hardcodeFolded: [
      /\bAnalyticsInfo\.VersionInfo\s*\[\s*["']DeviceFamily["']\s*\]/,
      /\bDeviceFamily\s*(?:==|!=)\s*["']Windows\.(?:Mobile|Desktop|Xbox|Tablet)["']/,
    ],
    adaptiveApi: /\b(?:AdaptiveTrigger|VisualStateManager|SizeChanged|ActualWidth|AppWindow|SpinaAdaptive\.Classify)\b/,
  },
  linux: {
    ext: /\.(?:rs|c|cpp|cc|h|hpp)$/,
    hardcodeCode: [
      /\bgdk_monitor_get_geometry\b/,
      /\bmonitor\.geometry\s*\(\s*\)/,
      /\b(?:is_tablet|is_phone|is_foldable)\b[^\n;]*\b(?:env::var|uname|chassis|CHASSIS)\b/i,
    ],
    hardcodeFolded: [
      /\bfs::read_to_string\s*\(\s*["']\/etc\/machine-info["']\s*\)/,
      /\bstd::fs::read_to_string\s*\(\s*["']\/etc\/machine-info["']\s*\)/,
      /\bCommand::new\s*\(\s*["']hostnamectl["']\s*\)/,
      /\b(?:fopen|open)\s*\(\s*["']\/etc\/machine-info["']/,
      /\bCHASSIS\s*=\s*(?:tablet|handset|phone)\b/i,
    ],
    adaptiveApi: /\b(?:AdwBreakpoint|AdwNavigationSplitView|adw_breakpoint_new|gtk_widget_get_width|spina-size-|spina_adaptive::classify)\b/,
  },
  web: {
    ext: /\.(?:ts|tsx|js|jsx|mjs|cjs)$/,
    hardcodeCode: [
      /\bnavigator(?:\?\.|\.)userAgent\b/,
      /\bnavigator(?:\?\.|\.)userAgentData(?:\?\.|\.)mobile\b/,
      /\bnavigator(?:\?\.|\.)platform\b/,
      /\b(?:window(?:\?\.|\.))?screen(?:\?\.|\.)(?:width|height|availWidth|availHeight)\b/,
      /\b(?:isMobile|isTablet)\b[^\n;]*\buserAgent\b/i,
    ],
    hardcodeFolded: [
      /\bnavigator(?:\?\.)?\s*\[\s*["']userAgent(?:Data)?["']\s*\]/,
      /\bnavigator(?:\?\.)?\s*\[\s*["']platform["']\s*\]/,
      /\bglobalThis(?:\?\.)?\s*\[\s*["']navigator["']\s*\](?:\?\.)?\s*\[\s*["']userAgent(?:Data)?["']\s*\]/,
      /\bwindow(?:\?\.)?\s*\[\s*["']screen["']\s*\](?:\?\.)?\s*\[\s*["'](?:width|height|availWidth|availHeight)["']\s*\]/,
      /\bscreen(?:\?\.)?\s*\[\s*["'](?:width|height|availWidth|availHeight)["']\s*\]/,
    ],
    adaptiveApi: /\b(?:ResizeObserver|matchMedia|innerWidth|@container|classifyAdaptive)\b/,
  },
};

function surfaceForPath(rel, p) {
  if (rel.startsWith(`${p.apple}/`) || /^(?:apple|macos|ios)\//.test(rel)) return 'apple';
  if (rel.startsWith(`${p.android}/`) || rel.startsWith('android/')) return 'android';
  if (rel.startsWith(`${p.harmony}/`) || rel.startsWith('harmony/')) return 'harmony';
  if (rel.startsWith(`${p.windows}/`) || rel.startsWith('windows/')) return 'windows';
  if (rel.startsWith(`${p.linux}/`) || rel.startsWith('linux/')) return 'linux';
  if (rel.startsWith(`${p.web}/`) || rel.startsWith('web/') || rel.startsWith('clients/')) return 'web';
  return null;
}

export function checkAdaptive(repoRoot, config, { inventory = null } = {}) {
  if (!config.adaptive?.enabled) {
    return {
      invariant: 'INV_ADAPTIVE_NO_DEVICE_HARDCODE',
      ok: true,
      skipped_reason: 'adaptive contract not enabled',
      errors: [],
      findings: [],
    };
  }
  const p = resolvePaths(config);
  const shellPrefixes = [...new Set([...SHELL_PREFIXES, `${p.apple}/`, `${p.android}/`, `${p.harmony}/`, `${p.windows}/`, `${p.linux}/`, `${p.web}/`])];
  const errors = [];
  const findings = [];
  const inv = inventory ?? inventoryRepo(repoRoot);
  errors.push(...inv.readErrors);

  for (const abs of inv.files) {
    const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
    if (!shellPrefixes.some((pf) => rel.startsWith(pf))) continue;
    if (rel.startsWith('contracts/') || rel.endsWith('.md')) continue;
    const isGen = GENERATED_RE.test(rel);
    const isTest = TEST_DIR_RE.test(rel) || TEST_FILE_RE.test(rel);
    if (isGen || isTest) continue;
    const surface = surfaceForPath(rel, p);
    if (!surface) continue;
    const rule = SURFACE_RULES[surface];
    if (!rule.ext.test(rel)) continue;

    let raw;
    try {
      raw = fs.readFileSync(abs, 'utf8');
    } catch (err) {
      errors.push(`INV_ADAPTIVE_NO_DEVICE_HARDCODE: failed reading ${rel}: ${err.message}`);
      continue;
    }

    const lang = langForPath(rel);
    const stripped = stripComments(raw, { lang });
    const folded = foldStrConcat(stripped, { lang });
    const foldedCode = maskStrings(folded, { lang });
    const masked = maskStrings(stripped, { lang });
    const isAdaptive = rule.adaptiveApi.test(masked) ? 1 : 0;

    let hit = null;
    for (const rx of rule.hardcodeFolded) {
      const globalRx = new RegExp(rx.source, rx.flags.includes('g') ? rx.flags : `${rx.flags}g`);
      for (const m of folded.matchAll(globalRx)) {
        // Splice marker into the FULL source so closing template delimiters stay intact.
        const probe = folded.slice(0, m.index) + ' __SPINA_ANCHOR__ ' + folded.slice(m.index);
        if (maskStrings(probe, { lang }).includes('__SPINA_ANCHOR__')) {
          hit = m[0];
          break;
        }
      }
      if (hit) break;
    }
    if (!hit) {
      for (const rx of rule.hardcodeCode) {
        const m = masked.match(rx) ?? foldedCode.match(rx);
        if (m) { hit = m[0]; break; }
      }
    }
    const decision = decideAdaptiveGuard(0, 0, 0, isAdaptive, hit ? 1 : 0);
    if (decision === 1) {
      const msg = `INV_ADAPTIVE_NO_DEVICE_HARDCODE (${surface}): "${rel}" branches on device identity/screen (${hit}); use adaptive layout contract instead`;
      errors.push(msg);
      findings.push({ surface, file: rel, match: hit });
    }
  }

  return {
    invariant: 'INV_ADAPTIVE_NO_DEVICE_HARDCODE',
    ok: errors.length === 0,
    errors,
    findings,
  };
}
