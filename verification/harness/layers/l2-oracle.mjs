/**
 * Full 20/20 Python differential oracle parity check (10 spina_invariants + 6 spina_adaptive + 4 spina_lifecycle)
 * and adaptive.json fuzz case generator for Layer 2.
 */

import { validateConfigModel, expandDefaultBridge, expandDefaultMacosTcc } from '../../../src/kernel/config.mjs';
import { resolveCellStatus, evaluateMatrixGate } from '../../../src/invariants/cell-matrix.mjs';
import { checkOwnerValid, checkStoreBudget, checkGoDaemonFile, checkRatchetMonotonic } from '../../../src/invariants/check-ratchet.mjs';
import { adaptiveValidateBreakpoints, adaptiveClassifyTier, adaptiveValidateTierSpec, adaptiveEffectivePanes, adaptiveHingeAvoidance } from '../../../src/invariants/adaptive.mjs';
import { decideAdaptiveGuard } from '../../../src/invariants/check-adaptive.mjs';
import { classifyUpgradeDrift, tightenRatchetCap, computeGateReceiptVerdict, canRemovePlatform } from '../../../src/kernel/lifecycle.mjs';
import { execSafe } from '../lib/proc.mjs';

const TIER_IDS = ['cover', 'compact', 'medium_fold', 'expanded', 'wide'];
const DENSITIES = ['compact', 'regular', 'comfortable'];
const NAVS = ['bottom_bar_single_pane', 'navigation_rail_two_pane', 'split_view_two_pane', 'permanent_sidebar_three_pane', 'tabletop_top_stage_bottom_controls'];

export function genAdaptiveCase(rng, idx) {
  const m = idx % 8;
  const base = () => ({
    schema_version: 1,
    postures: ['flat', 'tabletop', 'book'],
    compact_height_max: rng.pick([360, 480, 600]),
    tiers: [
      { id: TIER_IDS[0], min_width: 0, pane_count: 1, density: 'compact', gutter: 12, min_touch_target: 48, nav_pattern: NAVS[0] },
      { id: TIER_IDS[1], min_width: rng.pick([360, 375, 400]), pane_count: 1, density: 'regular', gutter: 16, min_touch_target: 48, nav_pattern: NAVS[0] },
      { id: TIER_IDS[2], min_width: rng.pick([580, 600, 640]), pane_count: 2, density: 'regular', gutter: 20, min_touch_target: 48, nav_pattern: NAVS[1] },
      { id: TIER_IDS[3], min_width: rng.pick([840, 900]), pane_count: 2, density: 'comfortable', gutter: 24, min_touch_target: 48, nav_pattern: NAVS[2] },
      { id: TIER_IDS[4], min_width: rng.pick([1200, 1440]), pane_count: 3, density: 'comfortable', gutter: 24, min_touch_target: 48, nav_pattern: NAVS[3] },
    ],
  });
  const doc = base();
  if (m === 0 || m === 1) return { doc, expectValid: true, mustFail: false };
  if (m === 2) { doc.tiers[0].min_width = 1; return { doc, expectValid: false, mustFail: true }; }
  if (m === 3) { doc.tiers[2].min_width = doc.tiers[1].min_width; return { doc, expectValid: false, mustFail: true }; }
  if (m === 4) { doc.tiers[1].max_width = doc.tiers[2].min_width - 1; return { doc, expectValid: false, mustFail: true }; }
  if (m === 5) { doc.tiers[1].min_touch_target = rng.pick([40, 44, 47]); return { doc, expectValid: false, mustFail: true }; }
  if (m === 6) { doc.tiers[0].pane_count = 2; return { doc, expectValid: false, mustFail: true }; }
  doc.tiers[1].nav_pattern = rng.pick(['bad_nav', 'x"; system("id") //']);
  doc.tiers[1].density = rng.pick(DENSITIES);
  return { doc, expectValid: false, mustFail: true };
}

export function checkFullOracleParity(rng) {
  const cases = Array.from({ length: 64 }, () => ({
    archetype: rng.int(0, 2), hasBridge: rng.int(0, 1), hasAudioRt: rng.int(0, 1), audioRt: rng.int(0, 1),
    hasTransport: rng.int(0, 1), hasMacosTcc: rng.int(0, 1), macosTcc: rng.int(0, 1), hasMacosPlatform: rng.int(0, 1),
    macosTccLinkedNonMacos: rng.int(0, 1), unknownKeyCount: rng.int(0, 2), platformCount: rng.int(0, 3),
    i18nMode: rng.int(0, 2), tokensMode: rng.int(0, 2), schemaMode: rng.int(0, 2), bridgeMode: rng.int(0, 2), transportMode: rng.int(0, 2),
    applicable: rng.int(0, 2), hasReason: rng.int(0, 1), tcAvail: rng.int(0, 2), passed: rng.int(0, 1),
    mode: rng.int(0, 1), failCount: rng.int(0, 2), unprovCount: rng.int(0, 2), missReason: rng.int(0, 1),
    hasOwner: rng.int(0, 1), ownerCount: rng.int(0, 3),
    fileLoc: rng.pick([0, 499, 500, 501, 1000, 1001]), aggLoc: rng.pick([0, 1200, 1201]), hasRatchet: rng.int(0, 1), cap: rng.pick([500, 600]), aggCap: rng.pick([1200, 1300]),
    b0: rng.pick([0, 1]), b1: rng.pick([0, 375]), b2: rng.pick([375, 600]), b3: rng.pick([600, 840]), b4: rng.pick([840, 1200, 4097]),
    width: rng.pick([0, 374, 375, 599, 600, 839, 840, 1199, 1200, 2000]),
    tier: rng.int(0, 5), panes: rng.int(0, 4), density: rng.int(0, 3), gutter: rng.pick([3, 4, 16, 64, 65]),
    touch: rng.pick([43, 44, 47, 48, 52]), nav: rng.int(0, 5), isAH: rng.int(0, 1), posture: rng.int(0, 3),
    inC: rng.int(0, 1), isT: rng.int(0, 1), isG: rng.int(0, 1), isA: rng.int(0, 1), isH: rng.int(0, 1),
    upgBanner: rng.int(0, 2), upgContract: rng.int(0, 2), upgSemantic: rng.int(0, 2), upgLocal: rng.int(0, 2),
    prevCap: rng.pick([0, 500, 600, 1200]), measuredLoc: rng.pick([0, 480, 550, 600, 750, 1201]),
    dirty: rng.int(0, 2), remCount: rng.int(0, 3), isTccDep: rng.int(0, 2), hasEdits: rng.int(0, 2),
  }));
  const py = `import json,sys
out=[]
for c in json.loads(sys.stdin.read()):
  ac = 2 if c["archetype"]>1 else 9 if c["macosTccLinkedNonMacos"]==1 else (4 if (c["hasAudioRt"]>0 or c["audioRt"]>0) else 5 if c["hasBridge"]>0 else 8 if (c["macosTcc"]==1 and c["hasMacosPlatform"]==0) else 0) if c["archetype"]==1 else (6 if c["hasTransport"]>0 else 7 if (c["hasMacosTcc"]>0 or c["macosTcc"]>0) else 0)
  sc = 1 if c["unknownKeyCount"]>0 else 3 if c["platformCount"]==0 else 10 if (c["i18nMode"]>1 or c["tokensMode"]>1 or c["schemaMode"]>1 or c["bridgeMode"]>1 or c["transportMode"]>1) else 0
  eb = 2 if c["archetype"]==1 else (0 if c["hasBridge"]==0 else c["bridgeMode"])
  et = (1 if c["hasMacosTcc"]==0 else c["macosTcc"]) if (c["archetype"]==1 and c["hasMacosPlatform"]==1) else 0
  cs = (2 if c["hasReason"]==1 else 1) if c["applicable"]==0 else 1 if c["applicable"]!=1 else 3 if c["tcAvail"]==0 else 1 if c["tcAvail"]!=1 else (0 if c["passed"]==1 else 1)
  mv = 1 if (c["failCount"]>0 or c["missReason"]>0) else ((1 if c["mode"]==1 else 2) if c["unprovCount"]>0 else 0)
  ov = (c["ownerCount"]==1 and c["hasOwner"]==1)
  sb = (3 if (c["cap"]<c["fileLoc"] or c["aggCap"]<c["aggLoc"]) else 0) if c["hasRatchet"]==1 else (1 if c["fileLoc"]>500 else (2 if c["aggLoc"]>1200 else 0))
  gd = (3 if c["cap"]<c["fileLoc"] else 0) if c["hasRatchet"]==1 else (1 if c["fileLoc"]>1000 else 0)
  rm = c["fileLoc"]<=c["cap"]
  bp = 1 if c["b0"]!=0 else (2 if (c["b1"]<=c["b0"] or c["b2"]<=c["b1"] or c["b3"]<=c["b2"] or c["b4"]<=c["b3"]) else (3 if c["b4"]>4096 else 0))
  ct = 0 if c["width"]<c["b1"] else (1 if c["width"]<c["b2"] else (2 if c["width"]<c["b3"] else (3 if c["width"]<c["b4"] else 4)))
  ts = 1 if c["tier"]>4 else (2 if (c["panes"]<1 or c["panes"]>3 or (c["tier"]==0 and c["panes"]>1)) else (3 if c["density"]>2 else (4 if (c["gutter"]<4 or c["gutter"]>64) else (5 if (c["touch"]<44 or (c["isAH"]==1 and c["touch"]<48)) else (6 if c["nav"]>4 else 0)))))
  ep = 1 if c["tier"]==0 else (2 if c["posture"] in (1, 2) else (1 if c["panes"]<1 else (3 if c["panes"]>3 else c["panes"])))
  ha = c["posture"]==1 or c["posture"]==2
  gd2 = 2 if c["inC"]==1 else (3 if c["isT"]==1 else (4 if c["isG"]==1 else (1 if c["isH"]==1 else (4 if c["isA"]==1 else 0))))
  ud = 4 if c["upgLocal"]>0 else (2 if c["upgContract"]>0 else (3 if c["upgSemantic"]>0 else (1 if c["upgBanner"]>0 else 0)))
  rt = c["measuredLoc"] if c["measuredLoc"]<c["prevCap"] else c["prevCap"]
  gv = 1 if c["failCount"]>0 else (1 if (c["mode"]==1 and (c["unprovCount"]>0 or c["dirty"]>0)) else (2 if c["unprovCount"]>0 else 0))
  pr = 1 if c["remCount"]<1 else (2 if c["isTccDep"]>0 else (3 if c["hasEdits"]>0 else 0))
  out.append([ac,sc,eb,et,cs,mv,ov,sb,gd,rm,bp,ct,ts,ep,ha,gd2,ud,rt,gv,pr])
print(json.dumps(out))`;
  const r = execSafe('python3', ['-c', py], { input: JSON.stringify(cases), timeout: 10000 });
  if (!r.ok) return 1;
  const exp = JSON.parse(r.stdout);
  let div = 0;
  for (let i = 0; i < cases.length; i++) {
    const c = cases[i], e = exp[i];
    if (validateConfigModel({ kind: 'archetype', ...c }) !== e[0]
      || validateConfigModel({ kind: 'shape', ...c }) !== e[1]
      || expandDefaultBridge(c.archetype, c.hasBridge, c.bridgeMode) !== e[2]
      || expandDefaultMacosTcc(c.archetype, c.hasMacosPlatform, c.hasMacosTcc, c.macosTcc) !== e[3]
      || resolveCellStatus(c.applicable, c.hasReason, c.tcAvail, c.passed) !== e[4]
      || evaluateMatrixGate(c.mode, c.failCount, c.unprovCount, c.missReason) !== e[5]
      || checkOwnerValid(c.ownerCount, c.hasOwner) !== e[6]
      || checkStoreBudget(c.fileLoc, c.aggLoc, c.hasRatchet, c.cap, c.aggCap) !== e[7]
      || checkGoDaemonFile(c.fileLoc, c.hasRatchet, c.cap) !== e[8]
      || checkRatchetMonotonic(c.cap, c.fileLoc) !== e[9]
      || adaptiveValidateBreakpoints(c.b0, c.b1, c.b2, c.b3, c.b4) !== e[10]
      || adaptiveClassifyTier(c.width, c.b1, c.b2, c.b3, c.b4) !== e[11]
      || adaptiveValidateTierSpec(c.tier, c.panes, c.density, c.gutter, c.touch, c.nav, c.isAH) !== e[12]
      || adaptiveEffectivePanes(c.tier, c.posture, c.panes) !== e[13]
      || adaptiveHingeAvoidance(c.posture) !== e[14]
      || decideAdaptiveGuard(c.inC, c.isT, c.isG, c.isA, c.isH) !== e[15]
      || classifyUpgradeDrift(c.upgBanner, c.upgContract, c.upgSemantic, c.upgLocal) !== e[16]
      || tightenRatchetCap(c.prevCap, c.measuredLoc) !== e[17]
      || computeGateReceiptVerdict(c.mode, c.failCount, c.unprovCount, c.dirty) !== e[18]
      || canRemovePlatform(c.remCount, c.isTccDep, c.hasEdits) !== e[19]) div++;
  }
  return div;
}
