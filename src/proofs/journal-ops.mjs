/**
 * Journal projection (`projectJournal`), accounting gate (`checkUiChangeAccounted`),
 * event recording (`recordJournalEvent`), and drift worklist emission (`runDrift`).
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { ALL_PLATFORMS } from '../kernel/constants.mjs';
import { assertNoSymlinkEscape } from '../kernel/hash.mjs';
import { canonicalJsonDigest, cleanGitEnv } from '../kernel/lifecycle.mjs';
import { cmpCodeUnit, isPlainObject, isStrictIsoDate, readJsonSafe, writeFileAtomicExcl } from '../kernel/utils.mjs';
import { validateJournalEventSchema } from '../invariants/ui-bookkeeping.mjs';
import { buildOwnershipGraph } from '../invariants/ownership.mjs';
import { runClassify } from '../invariants/classify.mjs';
import { loadReceiptIndex, lookupReceiptBySignature } from './proof-shards.mjs';
import {
  SHA256_HEX_RE,
  cacheRelDir,
  changeAccountedVerdict,
  collectJournalMutations,
  computeIdempotencyKey,
  computeTreeSha,
  daysBetweenIso,
  formatUtcCompact,
  generateEventId,
  hashInputBlobs,
  journalRelDir,
  loadExternalEvidenceDigests,
  loadJournalEvents,
  normPosix,
  obligationClosedByClosure,
  resolveMaxOpen,
  resolveSlaDays,
  verifyRefactorEventProofs,
} from './journal.mjs';

export function projectJournal(repoRoot, config, {
  events = null,
  receiptsPath = null,
  faberEvidencePath = null,
  strict = null,
  now = new Date(),
  deterministic = false,
  writeCache = false,
} = {}) {
  const nowDate = now instanceof Date ? now : new Date(now);
  const todayIso = nowDate.toISOString().slice(0, 10);
  const loaded = events !== null ? { events, errors: [] } : loadJournalEvents(repoRoot, config, { today: todayIso });
  const evList = loaded.events;
  const sorted = [...evList].sort((a, b) => cmpCodeUnit(a.event_id ?? '', b.event_id ?? ''));
  const evidenceIdx = loadExternalEvidenceDigests({ receiptsPath, faberEvidencePath });
  const errors = [...loaded.errors, ...evidenceIdx.errors];
  const strictProofs = strict === null ? Boolean(config?.journal?.strict) : Boolean(strict);

  const uiChanges = sorted.filter((e) => e.kind === 'ui_change');
  const closures = sorted.filter((e) => e.kind === 'platform_closure');
  const variances = sorted.filter((e) => e.kind === 'platform_variance');
  const refactors = sorted.filter((e) => e.kind === 'refactor_verified');

  // Verify every refactor_verified event against external receipts/evidence (fails closed when strict or supplied).
  for (const rf of refactors) {
    const check = verifyRefactorEventProofs(rf, evidenceIdx, { strict: strictProofs });
    if (!check.ok) errors.push(`${rf.event_id}: ${check.error}`);
  }

  const byPlatform = Object.fromEntries(
    (config?.platforms ?? ALL_PLATFORMS).map((p) => [p, { open_obligations: [], wip_count: 0, overdue_count: 0 }]),
  );
  const openObligations = [];
  const closedObligations = [];
  const missingVisualProofs = [];

  for (const ev of uiChanges) {
    const reqByCap = isPlainObject(ev.required_by_capability) ? ev.required_by_capability : null;
    const pairs = [];
    if (reqByCap) {
      for (const [capId, plats] of Object.entries(reqByCap).sort((a, b) => cmpCodeUnit(a[0], b[0]))) {
        for (const plat of (Array.isArray(plats) ? plats : [])) pairs.push([plat, capId]);
      }
    } else {
      const reqPlatforms = Array.isArray(ev.required_platforms) ? ev.required_platforms : [];
      const capIds = Array.isArray(ev.capability_ids) && ev.capability_ids.length > 0 ? ev.capability_ids : ['DESIGN_SYSTEM'];
      for (const plat of reqPlatforms) {
        for (const capId of capIds) pairs.push([plat, capId]);
      }
    }
    const tier = ev.sla_tier ?? 'P1-Consumer';
    const hardDays = resolveSlaDays(tier, config);
    const createdMs = Date.parse(ev.created_at);
    const dueIso = typeof ev.due_at === 'string'
      ? ev.due_at
      : new Date(createdMs + hardDays * 86400000).toISOString();
    const overdue = nowDate.getTime() > Date.parse(dueIso);

    for (const [plat, capId] of pairs) {
      let closingEvent = null;
      for (const cl of closures) {
        const cites = Array.isArray(cl.closes_events) && cl.closes_events.includes(ev.event_id) ? 1 : 0;
        const pMatch = Array.isArray(cl.origin_platforms) && cl.origin_platforms.includes(plat) ? 1 : 0;
        const cMatch = Array.isArray(cl.capability_ids) && cl.capability_ids.includes(capId) ? 1 : 0;
        const evidenceOk = isPlainObject(cl.view_blobs) && Object.keys(cl.view_blobs).length > 0 ? 1 : 0;
        if (obligationClosedByClosure(1, pMatch, cMatch, cites, evidenceOk) === 1) {
          closingEvent = cl;
          break;
        }
      }
      if (!closingEvent) {
        for (const vr of variances) {
          const cites = Array.isArray(vr.closes_events) && vr.closes_events.includes(ev.event_id) ? 1 : 0;
          const targets = Array.isArray(vr.target_platforms) ? vr.target_platforms : (Array.isArray(vr.origin_platforms) ? vr.origin_platforms : []);
          const pMatch = targets.includes(plat) ? 1 : 0;
          const cMatch = Array.isArray(vr.capability_ids) && vr.capability_ids.includes(capId) ? 1 : 0;
          if (obligationClosedByClosure(1, pMatch, cMatch, cites, 1) === 1) {
            closingEvent = vr;
            break;
          }
        }
      }
      if (closingEvent) {
        closedObligations.push({
          event_id: ev.event_id,
          platform: plat,
          capability_id: capId,
          closed_by: closingEvent.event_id,
          closed_kind: closingEvent.kind,
          capability_ids: [capId],
        });
        if (closingEvent.kind === 'platform_closure') {
          const faberHash = closingEvent.evidence_refs?.faber_render_sha256 ?? null;
          if (!faberHash || (evidenceIdx.supplied && !evidenceIdx.digests.get(faberHash)?.has('faber_render_sha256'))) {
            missingVisualProofs.push({ event_id: closingEvent.event_id, platform: plat, capability_id: capId, capability_ids: [capId], faber_render_sha256: faberHash });
          }
        }
      } else {
        const entry = {
          event_id: ev.event_id,
          platform: plat,
          capability_id: capId,
          capability_ids: [capId],
          taxonomy: ev.taxonomy ?? [],
          origin_platforms: ev.origin_platforms ?? [],
          origin_input_blobs: ev.input_blobs ?? {},
          spec_refs: ev.spec_refs ?? [],
          summary: ev.summary,
          sla_tier: tier,
          due_at: dueIso,
          overdue,
        };
        openObligations.push(entry);
        if (!byPlatform[plat]) byPlatform[plat] = { open_obligations: [], wip_count: 0, overdue_count: 0 };
        byPlatform[plat].open_obligations.push(entry);
        byPlatform[plat].wip_count++;
        if (overdue) byPlatform[plat].overdue_count++;
      }
    }
  }

  const expiringVariances = [];
  const expiredVariances = [];
  for (const vr of variances) {
    if (vr.permanent === false && isStrictIsoDate(vr.review_by)) {
      const daysLeft = daysBetweenIso(todayIso, vr.review_by);
      if (daysLeft < 0) expiredVariances.push({ event_id: vr.event_id, review_by: vr.review_by, days_left: daysLeft, os_boundary: vr.os_boundary });
      else if (daysLeft <= 14) expiringVariances.push({ event_id: vr.event_id, review_by: vr.review_by, days_left: daysLeft, os_boundary: vr.os_boundary });
    }
  }

  const eventsStatus = Object.fromEntries(
    uiChanges.map((ev) => {
      const openPlats = [...new Set(openObligations.filter((o) => o.event_id === ev.event_id).map((o) => o.platform))].sort(cmpCodeUnit);
      return [ev.event_id, { status: openPlats.length === 0 ? 'CLOSED' : 'OPEN', open_platforms: openPlats }];
    }),
  );

  const projection = {
    ok: errors.length === 0,
    ...(deterministic ? {} : { generated_at: nowDate.toISOString() }),
    event_count: sorted.length,
    counts: {
      ui_changes: uiChanges.length,
      closures: closures.length,
      variances: variances.length,
      refactors: refactors.length,
      open_obligations: openObligations.length,
      closed_obligations: closedObligations.length,
      overdue_obligations: openObligations.filter((o) => o.overdue).length,
      expiring_variances: expiringVariances.length,
      expired_variances: expiredVariances.length,
      missing_visual_proofs: missingVisualProofs.length,
    },
    events_status: eventsStatus,
    open_obligations: openObligations,
    closed_obligations: closedObligations,
    by_platform: byPlatform,
    expiring_variances: expiringVariances,
    expired_variances: expiredVariances,
    missing_visual_proofs: missingVisualProofs,
    errors,
  };

  if (writeCache && projection.ok) {
    const outPath = path.join(repoRoot, cacheRelDir(config), 'projection.json');
    assertNoSymlinkEscape(repoRoot, outPath);
    writeFileAtomicExcl(outPath, JSON.stringify(projection, null, 2) + '\n');
    projection.cache_path = `${cacheRelDir(config)}/projection.json`;
  }
  return projection;
}

/**
 * Evaluate INV_UI_CHANGE_ACCOUNTED: every non-noise UI/UX change in `base..head`
 * must be covered by same-diff multi-platform update, new `ui_change` journal event,
 * valid `platform_variance`, or verified `refactor_verified` output-hash proof.
 */
export function checkUiChangeAccounted(repoRoot, config, {
  base = null,
  head = 'HEAD',
  includeWorkingTree = false,
  mode = 'dev',
  classification = null,
  addedJournalPaths = null,
  journalEvents = null,
  receiptsPath = null,
  faberEvidencePath = null,
  ownershipGraph = null,
} = {}) {
  if (!config?.journal?.enabled) {
    return {
      invariant: 'INV_UI_CHANGE_ACCOUNTED',
      ok: true,
      verdict: 'NOT_APPLICABLE',
      skipped_reason: '[journal] not enabled in spina.toml',
      unaccounted: [],
      errors: [],
    };
  }
  if (!base) {
    if (mode === 'release' || Boolean(config.journal.strict)) {
      return {
        invariant: 'INV_UI_CHANGE_ACCOUNTED',
        ok: false,
        verdict: 'FAIL',
        unaccounted: [],
        errors: ['INV_UI_CHANGE_ACCOUNTED: --base <ref> is required when [journal] is enabled in release or strict mode'],
      };
    }
    return {
      invariant: 'INV_UI_CHANGE_ACCOUNTED',
      ok: true,
      verdict: 'NOT_APPLICABLE',
      skipped_reason: 'no --base ref supplied (pass --base <ref> for diff accounting)',
      unaccounted: [],
      errors: [],
    };
  }
  const cls = classification ?? runClassify(repoRoot, config, { base, head, includeWorkingTree, ownershipGraph });
  const errors = [...cls.errors];
  const dirRel = journalRelDir(config);
  const addedSet = new Set(
    addedJournalPaths ?? collectJournalMutations(repoRoot, dirRel, { base, head, includeWorkingTree }).added,
  );
  const allEvents = journalEvents ?? loadJournalEvents(repoRoot, config).events;
  const newEvents = allEvents.filter((ev) => addedSet.has(ev._path));
  const evidenceIdx = loadExternalEvidenceDigests({ receiptsPath, faberEvidencePath });
  errors.push(...evidenceIdx.errors);

  const unaccounted = [];
  for (const obl of cls.obligations) {
    const isNoiseOrExempt = 0;
    const allPlatformsUpdated = obl.required_platforms.length === 0 ? 1 : 0;
    const hasUiChange = newEvents.some((ev) => {
      if (ev.kind !== 'ui_change') return false;
      if (!ev.capability_ids.includes(obl.capability_id)) return false;
      const capPlats = isPlainObject(ev.required_by_capability)
        ? ev.required_by_capability[obl.capability_id]
        : ev.required_platforms;
      const covered = new Set(Array.isArray(capPlats) ? capPlats : []);
      return obl.required_platforms.every((p) => covered.has(p));
    }) ? 1 : 0;
    const hasValidVariance = newEvents.some((ev) => {
      if (ev.kind !== 'platform_variance') return false;
      if (!ev.capability_ids.includes(obl.capability_id)) return false;
      return validateJournalEventSchema(ev, config, { diff: cls.diff_facts, capabilityScope: obl.scope }).ok;
    }) ? 1 : 0;
    const hasVerifiedRefactor = newEvents.some((ev) => {
      if (ev.kind !== 'refactor_verified') return false;
      if (!ev.capability_ids.includes(obl.capability_id)) return false;
      return verifyRefactorEventProofs(ev, evidenceIdx, { strict: mode === 'release' || Boolean(config.journal.strict) }).ok;
    }) ? 1 : 0;

    if (changeAccountedVerdict(isNoiseOrExempt, allPlatformsUpdated, hasUiChange, hasValidVariance, hasVerifiedRefactor) !== 0) {
      unaccounted.push(obl);
      errors.push(
        `INV_UI_CHANGE_ACCOUNTED: unaccounted UI/UX change on capability "${obl.capability_id}" `
        + `(missing platforms: [${obl.required_platforms.join(', ')}]; run \`spina record --base ${base} --summary "..."\`)`,
      );
    }
  }

  return {
    invariant: 'INV_UI_CHANGE_ACCOUNTED',
    ok: errors.length === 0,
    verdict: errors.length === 0 ? 'PASS' : 'FAIL',
    has_ui_change: cls.has_ui_change,
    obligations_checked: cls.obligations.length,
    new_events_count: newEvents.length,
    unaccounted,
    errors,
  };
}

/** Implement `spina record` — classify diff and append an immutable idempotent journal event. */
export function recordJournalEvent(repoRoot, config, {
  base,
  head = 'HEAD',
  includeWorkingTree = true,
  kind = 'ui_change',
  summary,
  capabilityIds = null,
  originPlatforms = null,
  closesEvents = [],
  osBoundary = null,
  permanent = false,
  reviewBy = null,
  approver = null,
  evidenceRefs = {},
  trackingRef = null,
  dryRun = false,
  now = new Date(),
} = {}) {
  if (!summary || String(summary).trim().length < 8) {
    return { ok: false, errors: ['spina record requires --summary with at least 8 characters'] };
  }
  const env = cleanGitEnv();
  const cls = runClassify(repoRoot, config, { base, head, includeWorkingTree });
  if (!cls.ok) return { ok: false, errors: cls.errors };

  const SLA_TIER_RANK = { 'P0-MVP': 0, 'P1-Consumer': 1, 'P2-Polish': 2 };
  const primary = cls.obligations[0] ?? null;
  const strictestTier = cls.obligations.length > 0
    ? cls.obligations.reduce((best, o) => {
        const t = o.tier ?? 'P1-Consumer';
        return (SLA_TIER_RANK[t] ?? 1) < (SLA_TIER_RANK[best] ?? 1) ? t : best;
      }, cls.obligations[0].tier ?? 'P1-Consumer')
    : 'P1-Consumer';
  const unionTax = cls.obligations.length > 0
    ? [...new Set(cls.obligations.flatMap((o) => o.taxonomy ?? []))].sort(cmpCodeUnit)
    : ['flow_interaction'];
  const resolvedCaps = capabilityIds?.length
    ? [...new Set(capabilityIds)].sort(cmpCodeUnit)
    : (cls.obligations.length > 0 ? [...new Set(cls.obligations.map((o) => o.capability_id))].sort(cmpCodeUnit) : ['DESIGN_SYSTEM']);
  const resolvedOrigin = originPlatforms?.length
    ? [...new Set(originPlatforms)].sort(cmpCodeUnit)
    : (cls.changed_platforms.length > 0 ? cls.changed_platforms : [config.platforms[0]]);
  const resolvedTax = kind === 'platform_variance'
    ? [...new Set([...(cls.obligations.length > 0 ? unionTax : ['visual_tokens']), 'platform_variance'])].sort(cmpCodeUnit)
    : unionTax;
  const inputFiles = cls.diff_facts?.changed_files ?? [];
  const inputBlobs = hashInputBlobs(repoRoot, inputFiles);
  const nowDate = now instanceof Date ? now : new Date(now);
  const eventId = generateEventId(nowDate);
  const idempKey = computeIdempotencyKey({
    kind,
    capability_ids: resolvedCaps,
    origin_platforms: resolvedOrigin,
    taxonomy: resolvedTax,
    input_blobs: inputBlobs,
    closes_events: closesEvents,
  });

  const existing = loadJournalEvents(repoRoot, config);
  const dup = existing.events.find((e) => e.idempotency_key === idempKey);
  if (dup) {
    return { ok: true, idempotent_skip: true, event: dup, path: dup._path, errors: [] };
  }

  const tier = strictestTier;
  const dueAt = new Date(nowDate.getTime() + resolveSlaDays(tier, config) * 86400000).toISOString();
  const reqPlats = [...new Set(cls.obligations.flatMap((o) => o.required_platforms))].sort(cmpCodeUnit);
  const autoExempt = Object.assign({}, ...cls.obligations.map((o) => o.auto_exempt_platforms ?? {}));

  const event = {
    schema_version: 1,
    event_id: eventId,
    idempotency_key: idempKey,
    kind,
    created_at: nowDate.toISOString(),
    origin_tree_sha: computeTreeSha(repoRoot, env),
    origin_platforms: resolvedOrigin,
    capability_ids: resolvedCaps,
    summary: String(summary).trim(),
    ...(trackingRef ? { tracking_ref: String(trackingRef) } : {}),
  };

  if (kind === 'ui_change') {
    event.taxonomy = resolvedTax;
    event.spec_refs = [...new Set(cls.obligations.flatMap((o) => o.spec_refs ?? []))].sort(cmpCodeUnit);
    event.required_platforms = reqPlats;
    if (cls.obligations.length > 0) {
      event.required_by_capability = Object.fromEntries(
        cls.obligations.map((o) => [o.capability_id, [...o.required_platforms].sort(cmpCodeUnit)]),
      );
    }
    event.auto_exempt_platforms = autoExempt;
    event.input_blobs = inputBlobs;
    event.sla_tier = tier;
    event.due_at = dueAt;
  } else if (kind === 'platform_closure') {
    event.closes_events = [...new Set(closesEvents)].sort(cmpCodeUnit);
    event.view_blobs = inputBlobs;
    event.evidence_refs = evidenceRefs;
  } else if (kind === 'platform_variance') {
    event.taxonomy = resolvedTax;
    event.os_boundary = osBoundary;
    event.capability_scope = cls.obligations.some((o) => o.scope === 'cross_platform')
      ? 'cross_platform'
      : (primary?.scope ?? 'cross_platform');
    event.permanent = Boolean(permanent);
    if (!permanent && reviewBy) event.review_by = reviewBy;
    if (permanent && approver) event.approver = approver;
    if (closesEvents.length > 0) event.closes_events = [...new Set(closesEvents)].sort(cmpCodeUnit);
    event.input_blobs = inputBlobs;
    event.changed_token_groups = cls.diff_facts?.changed_token_groups ?? [];
    event.diff_facts = cls.diff_facts;
  } else if (kind === 'refactor_verified') {
    event.input_blobs = inputBlobs;
    event.evidence_refs = evidenceRefs;
  }

  const vr = validateJournalEventSchema(event, config, {
    today: nowDate.toISOString().slice(0, 10),
    diff: cls.diff_facts,
    capabilityScope: event.capability_scope ?? primary?.scope ?? null,
    existingPermanentCount: existing.events.filter((e) => e.kind === 'platform_variance' && e.permanent === true).length,
  });
  if (!vr.ok) {
    return { ok: false, errors: vr.errors.map((e) => `${e.code}: ${e.message}`), event };
  }

  const ym = `${eventId.slice(0, 4)}-${eventId.slice(4, 6)}`;
  const relPath = `${journalRelDir(config)}/${ym}/${eventId}.json`;
  if (!dryRun) {
    const absPath = path.join(repoRoot, relPath);
    assertNoSymlinkEscape(repoRoot, absPath);
    writeFileAtomicExcl(absPath, JSON.stringify(event, null, 2) + '\n');
  }
  return { ok: true, idempotent_skip: false, dry_run: Boolean(dryRun), path: relPath, event, errors: [] };
}

/** Implement `spina drift [--emit-worklist] [--out <file>]`. */
export function runDrift(repoRoot, config, {
  emitWorklist = false,
  outPath = null,
  receiptsPath = null,
  faberEvidencePath = null,
  now = new Date(),
  mode = 'dev',
} = {}) {
  const loaded = loadJournalEvents(repoRoot, config, { today: (now instanceof Date ? now : new Date(now)).toISOString().slice(0, 10) });
  const proj = projectJournal(repoRoot, config, {
    events: loaded.events,
    receiptsPath,
    faberEvidencePath,
    now,
    writeCache: false,
  });
  const errors = [...loaded.errors, ...proj.errors];

  const wipBreaches = [];
  for (const [plat, info] of Object.entries(proj.by_platform)) {
    const countsByTier = new Map();
    for (const o of info.open_obligations) {
      const t = o.sla_tier ?? 'P1-Consumer';
      countsByTier.set(t, (countsByTier.get(t) ?? 0) + 1);
    }
    for (const [tier, count] of [...countsByTier.entries()].sort((a, b) => cmpCodeUnit(a[0], b[0]))) {
      const maxOpen = resolveMaxOpen(tier, config);
      if (count > maxOpen) {
        wipBreaches.push({ platform: plat, sla_tier: tier, wip_count: count, max_open: maxOpen });
      }
    }
  }
  if (mode === 'release') {
    for (const b of wipBreaches) {
      errors.push(`INV_WIP_BREACH: ${b.sla_tier} open obligations on "${b.platform}" (${b.wip_count} > ${b.max_open})`);
    }
    for (const o of proj.open_obligations) {
      if (o.overdue && (o.sla_tier === 'P0-MVP' || o.sla_tier === 'P1-Consumer')) {
        errors.push(`INV_SLA_OVERDUE: overdue ${o.sla_tier} obligation "${o.event_id}" on "${o.platform}" (${o.capability_id})`);
      }
    }
    for (const v of proj.expired_variances) {
      errors.push(`ERR_VARIANCE_EXPIRY: expired temporary variance "${v.event_id}" (review_by=${v.review_by})`);
    }
  }

  const worklist = {
    schema_version: 1,
    counts: proj.counts,
    by_platform: proj.by_platform,
    wip_breaches: wipBreaches,
    expiring_variances: proj.expiring_variances,
    expired_variances: proj.expired_variances,
    missing_visual_proofs: proj.missing_visual_proofs,
  };

  let writtenPath = null;
  if (emitWorklist || outPath) {
    const relOut = outPath ? outPath : path.join(repoRoot, cacheRelDir(config), 'nightly-worklist.json');
    const absOut = path.isAbsolute(relOut) ? relOut : path.join(repoRoot, relOut);
    if (absOut.startsWith(path.resolve(repoRoot) + path.sep)) {
      assertNoSymlinkEscape(repoRoot, absOut);
    }
    writeFileAtomicExcl(absOut, JSON.stringify(worklist, null, 2) + '\n');
    writtenPath = absOut;
  }

  return {
    ok: errors.length === 0,
    mode,
    worklist,
    out_path: writtenPath,
    errors,
  };
}

/** Ensure ownership graph helper is re-exported cleanly for CLI convenience. */
export { buildOwnershipGraph };
