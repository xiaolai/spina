/**
 * Ledger Migration Helper (RFC §7 & §8 Phase 1).
 *
 * Converts monolithic ledgers into sharded `contracts/capabilities/<ID>.json` manifests
 * with exact count-and-cell reconciliation (zero dropped capabilities or cells):
 *   - `--from-mochie-ledger <path>` (mochie-clients feature-parity-ledger.json)
 *   - `--from-capability-ledger <path>` (claviger capability-ledger.json)
 *
 * Default mode is dry-run (read-only); pass `--write` to emit sharded files.
 */

import fs from 'node:fs';
import path from 'node:path';
import { ALL_PLATFORMS, MAX_TEMP_VARIANCE_REVIEW_DAYS } from '../kernel/constants.mjs';
import { assertNoSymlinkEscape, cmpCodeUnit, sha256String } from '../kernel/hash.mjs';
import { computeIdempotencyKey, generateEventId, loadJournalEvents } from './journal.mjs';
import { projectJournal } from './journal-ops.mjs';
import { validateCapabilityManifest } from '../invariants/ownership.mjs';
import { validateJournalEventSchema } from '../invariants/ui-bookkeeping.mjs';
import { isPlainObject, isStrictIsoDate, readJsonSafe, writeFileAtomicExcl } from '../kernel/utils.mjs';

const INAPPLICABLE_STATUSES = new Set(['na', 'not_applicable', 'n/a', 'unsupported', 'inapplicable', 'excluded', 'none']);

const CAP_ID_SANITIZE_RE = /[^A-Z0-9_-]+/g;

function normalizeCapId(raw) {
  let id = String(raw ?? '').toUpperCase().replace(CAP_ID_SANITIZE_RE, '-').replace(/^-+|-+$/g, '');
  if (!id) id = 'CAP-UNKNOWN';
  if (!/^[A-Z]/.test(id)) id = `CAP-${id}`;
  return id.slice(0, 64);
}

function mapPlatformKey(k) {
  const low = String(k).toLowerCase();
  if (low === 'harmonyos' || low === 'ohos') return 'harmony';
  if (low === 'win' || low === 'win32' || low === 'winui') return 'windows';
  if (low === 'gtk' || low === 'gtk4') return 'linux';
  if (ALL_PLATFORMS.includes(low)) return low;
  return null;
}

function extractFilesFromCell(cell) {
  const files = new Set();
  if (isPlainObject(cell)) {
    for (const key of ['view_evidence', 'evidence', 'anchors', 'files']) {
      const list = cell[key];
      if (!Array.isArray(list)) continue;
      for (const item of list) {
        if (typeof item === 'string' && item.trim()) files.add(item.trim().replace(/\\/g, '/'));
        else if (isPlainObject(item) && typeof item.file === 'string' && item.file.trim()) {
          files.add(item.file.trim().replace(/\\/g, '/'));
        }
      }
    }
  }
  return [...files].sort(cmpCodeUnit);
}

function extractMochieCapabilities(doc) {
  const rawCaps = Array.isArray(doc.capabilities)
    ? doc.capabilities
    : Array.isArray(doc.features)
      ? doc.features
      : isPlainObject(doc.capabilities)
        ? Object.entries(doc.capabilities).map(([id, v]) => ({ id, ...(isPlainObject(v) ? v : {}) }))
        : null;
  if (!rawCaps) return { ok: false, error: 'Unrecognized mochie ledger format (expected capabilities array/object)' };

  const manifests = [];
  const skippedInapplicable = [];
  const openDrifts = [];
  let sourceCells = 0;
  let emittedCells = 0;
  let shippedCells = 0;

  for (const raw of rawCaps) {
    if (!isPlainObject(raw)) continue;
    const id = normalizeCapId(raw.id ?? raw.cap_id ?? raw.key);
    const title = String(raw.title ?? raw.name ?? raw.summary ?? id).trim() || id;
    const cellContainer = isPlainObject(raw.surfaces)
      ? raw.surfaces
      : isPlainObject(raw.platforms)
        ? raw.platforms
        : isPlainObject(raw.clients)
          ? raw.clients
          : isPlainObject(raw.cells)
            ? raw.cells
            : isPlainObject(raw.status)
              ? raw.status
              : {};
    const applicable = [];
    const inapplicablePlatforms = {};
    const files = {};
    const auxiliarySurfaces = {};
    for (const [pk, cell] of Object.entries(cellContainer).sort((a, b) => cmpCodeUnit(a[0], b[0]))) {
      sourceCells++;
      const plat = mapPlatformKey(pk);
      const cellFiles = extractFilesFromCell(cell);
      const st = String(isPlainObject(cell) ? (cell.status ?? cell.state ?? '') : cell).toLowerCase();
      const obligation = isPlainObject(cell) ? String(cell.obligation ?? '').toLowerCase() : '';
      const isInapplicable = INAPPLICABLE_STATUSES.has(st) || INAPPLICABLE_STATUSES.has(obligation);
      const targetKey = plat ?? pk;
      if (plat) {
        if (isInapplicable) {
          inapplicablePlatforms[plat] = st || obligation || 'not_applicable';
        } else {
          applicable.push(plat);
        }
        if (cellFiles.length > 0) files[plat] = cellFiles;
      } else {
        auxiliarySurfaces[pk] = { status: st || 'unknown', files: cellFiles };
      }
      emittedCells++;
      if (st === 'shipped' || st === 'verified' || st === 'pass' || st === 'done' || st === 'complete') {
        shippedCells++;
      } else if (st && !isInapplicable) {
        openDrifts.push({ capability_id: id, platform: targetKey, status: st });
      }
    }
    const finalPlats = [...new Set(applicable)];
    if (finalPlats.length === 0) {
      skippedInapplicable.push({
        id,
        title: title.length >= 4 ? title : `${title} capability`,
        inapplicable_platforms: inapplicablePlatforms,
        auxiliary_surfaces: auxiliarySurfaces,
      });
      continue;
    }
    manifests.push({
      schema_version: 1,
      id,
      scope: 'cross_platform',
      branch: typeof raw.branch === 'string' ? raw.branch : (typeof raw.domain === 'string' ? raw.domain : 'GENERAL'),
      tier: typeof raw.tier === 'string' ? raw.tier : 'P1-Consumer',
      title: title.length >= 4 ? title : `${title} capability`,
      applicable_platforms: finalPlats,
      ...(Object.keys(inapplicablePlatforms).length > 0 ? { inapplicable_platforms: inapplicablePlatforms } : {}),
      spec_refs: Array.isArray(raw.spec_refs) ? raw.spec_refs.filter((s) => typeof s === 'string') : (typeof raw.spec_ref === 'string' && raw.spec_ref ? [raw.spec_ref] : []),
      token_groups: Array.isArray(raw.token_groups) ? raw.token_groups.filter((s) => typeof s === 'string') : [],
      i18n_prefixes: Array.isArray(raw.i18n_prefixes) ? raw.i18n_prefixes.filter((s) => typeof s === 'string') : [],
      routes: Array.isArray(raw.routes) ? raw.routes.filter((s) => typeof s === 'string') : [],
      files,
      ...(Object.keys(auxiliarySurfaces).length > 0 ? { auxiliary_surfaces: auxiliarySurfaces } : {}),
    });
  }

  return {
    ok: true,
    source_caps: rawCaps.length,
    emitted_caps: manifests.length,
    skipped_inapplicable: skippedInapplicable,
    source_cells: sourceCells,
    emitted_cells: emittedCells,
    shipped_cells: shippedCells,
    open_drifts: openDrifts,
    manifests,
  };
}

function extractClavigerCapabilities(doc) {
  const rawCaps = Array.isArray(doc.capabilities)
    ? doc.capabilities
    : isPlainObject(doc.capabilities)
      ? Object.entries(doc.capabilities).map(([id, v]) => ({ id, ...(isPlainObject(v) ? v : {}) }))
      : isPlainObject(doc.entries)
        ? Object.entries(doc.entries).map(([id, v]) => ({ id, ...(isPlainObject(v) ? v : {}) }))
        : Array.isArray(doc)
          ? doc
          : null;
  if (!rawCaps) return { ok: false, error: 'Unrecognized capability-ledger format' };
  return extractMochieCapabilities({ capabilities: rawCaps });
}

function uniqueEventId(dateObj, usedIds) {
  let evId = generateEventId(dateObj);
  while (usedIds.has(evId)) evId = generateEventId(dateObj);
  usedIds.add(evId);
  return evId;
}

function addDaysIso(isoDate, days) {
  const [y, m, d] = isoDate.split('-').map((n) => Number.parseInt(n, 10));
  const dt = new Date(Date.UTC(y, m - 1, d + days));
  return dt.toISOString().slice(0, 10);
}

function daysBetweenIso(fromIso, toIso) {
  const toUtc = (s) => {
    const [y, m, d] = s.split('-').map((n) => Number.parseInt(n, 10));
    return Date.UTC(y, m - 1, d);
  };
  return Math.round((toUtc(toIso) - toUtc(fromIso)) / 86400000);
}

function writeJournalEventsPartitioned(repoRoot, journalDir, events) {
  const written = [];
  const rootResolved = path.resolve(repoRoot);
  for (const ev of events) {
    const ym = `${ev.event_id.slice(0, 4)}-${ev.event_id.slice(4, 6)}`;
    const jAbs = path.isAbsolute(journalDir)
      ? path.join(journalDir, ym)
      : path.join(repoRoot, journalDir, ym);
    if (jAbs.startsWith(rootResolved + path.sep)) {
      assertNoSymlinkEscape(repoRoot, jAbs);
    }
    fs.mkdirSync(jAbs, { recursive: true });
    const target = path.join(jAbs, `${ev.event_id}.json`);
    writeFileAtomicExcl(target, JSON.stringify(ev, null, 2) + '\n');
    written.push(path.relative(repoRoot, target).split(path.sep).join('/'));
  }
  return written;
}

function loadJournalEventsAt(repoRoot, journalDir, todayIso) {
  if (path.isAbsolute(journalDir)) {
    const resolved = path.resolve(journalDir);
    return loadJournalEvents(path.dirname(resolved), { journal: { dir: path.basename(resolved) } }, { today: todayIso });
  }
  return loadJournalEvents(repoRoot, { journal: { dir: journalDir } }, { today: todayIso });
}

function inferPlatformsFromText(heading, body, allowedPlatforms = ['macos']) {
  const allowed = Array.isArray(allowedPlatforms) && allowedPlatforms.length > 0
    ? allowedPlatforms.filter((p) => ALL_PLATFORMS.includes(p))
    : ['macos'];
  const allowedSet = new Set(allowed.length > 0 ? allowed : ['macos']);
  const checks = [
    ['macos', /\b(?:macos|mac os|appkit|nswindow|nsfont|command-comma|darwin)\b/i],
    ['ios', /\b(?:ios|uikit|uifont|ipad|iphone)\b/i],
    ['android', /\b(?:android|kotlin|jetpack compose|gradle|aapt2)\b/i],
    ['harmony', /\b(?:harmony(?:os)?|arkts|ohos)\b/i],
    ['windows', /\b(?:Windows|WinUI|Win32|XAML|Fluent)\b|\bwindows\s+(?:app|client|build|host|ui|shell|target)\b/],
    ['linux', /\b(?:linux|gtk4?|adwaita|wayland)\b/i],
    ['web', /\b(?:web|browser|mv3|firefox|chromium)\b/i],
    ['tui', /\b(?:TUI|PTY)\b|\btui\s+(?:app|client|surface|pane|mode)\b/],
  ];
  const scan = (txt) => {
    const hits = [];
    for (const [plat, re] of checks) {
      if (allowedSet.has(plat) && re.test(txt)) hits.push(plat);
    }
    return hits;
  };
  const fromHeading = scan(String(heading ?? ''));
  if (fromHeading.length > 0) return fromHeading;
  const fromBody = scan(String(body ?? ''));
  if (fromBody.length > 0) return fromBody;
  return allowed.length > 0 ? [allowed[0]] : ['macos'];
}

function inferOsBoundaryFromText(text, platforms) {
  const low = String(text ?? '').toLowerCase();
  if (platforms.length === 1 && platforms[0] === 'tui' && /\b(?:tui|blur|shadow|radius|elevation|raster)\b/.test(low)) {
    return 'modality_tui_no_pixel';
  }
  if (/\b(?:tcc|permission|microphone|camera|screen recording|accessibility permission|entitlement)\b/.test(low)) {
    return 'os_permission_tcc';
  }
  if (/\b(?:safe area|gesture|swipe|back gesture|notch|dynamic island)\b/.test(low)) {
    return 'os_safe_area_gesture';
  }
  if (/\b(?:ipc|transport|loopback|uds|socket|daemon wire)\b/.test(low)) {
    return 'os_ipc_transport';
  }
  if (/\b(?:window(?:ing)?|tray|toolbar|titlebar|header|sidepane|split view|menu bar|dock)\b/.test(low)) {
    return 'os_windowing_tray';
  }
  return 'os_chrome_material';
}

function parseVariancesMarkdownSections(mdText) {
  const lines = String(mdText ?? '').split(/\r?\n/);
  const sections = [];
  let inFence = false;
  let fenceChar = null;
  let fenceLen = 0;
  let curH2 = null;
  let curLevel = 0;
  let curHeading = null;
  let curParent = null;
  let curBody = [];

  const flush = () => {
    if (curHeading !== null) {
      const bodyStr = curBody.join('\n').trim();
      // Keep every level-3 variance entry AND every level-2 heading that has standalone prose (or has no ### children).
      if (curLevel === 3 || bodyStr.length > 0) {
        sections.push({ heading: curHeading.trim(), parent: curParent, level: curLevel, body: bodyStr });
      }
    }
    curHeading = null;
    curParent = null;
    curLevel = 0;
    curBody = [];
  };

  for (const line of lines) {
    const fm = line.match(/^(`{3,}|~{3,})/);
    if (fm) {
      const marker = fm[1];
      if (!inFence) {
        inFence = true;
        fenceChar = marker[0];
        fenceLen = marker.length;
      } else if (marker[0] === fenceChar && marker.length >= fenceLen && line.trim() === marker[0].repeat(line.trim().length)) {
        inFence = false;
        fenceChar = null;
        fenceLen = 0;
      }
      if (curHeading !== null) curBody.push(line);
      continue;
    }
    if (!inFence && /^##\s+/.test(line)) {
      flush();
      curH2 = line.replace(/^##\s+/, '').trim();
      curHeading = curH2;
      curParent = null;
      curLevel = 2;
      continue;
    }
    if (!inFence && /^###\s+/.test(line)) {
      flush();
      curHeading = line.replace(/^###\s+/, '').trim();
      curParent = curH2;
      curLevel = 3;
      continue;
    }
    if (curHeading !== null) curBody.push(line);
  }
  flush();
  return sections;
}

function migrateDriftQueue(repoRoot, {
  fromDriftQueue,
  journalDir = '.spina/journal',
  write = false,
  now = new Date(),
} = {}) {
  const absSrc = path.isAbsolute(fromDriftQueue) ? fromDriftQueue : path.resolve(repoRoot, fromDriftQueue);
  const loaded = readJsonSafe(absSrc, fromDriftQueue, { requireObject: true, rejectDuplicateKeys: true });
  if (!loaded.ok) return { ok: false, errors: [loaded.error] };
  const doc = loaded.value;
  if (!Array.isArray(doc.drifts)) {
    return { ok: false, errors: ['Unrecognized drift queue format (expected object with drifts array)'] };
  }

  const nowDate = now instanceof Date ? now : new Date(now);
  const todayIso = nowDate.toISOString().slice(0, 10);
  const maxOpenDrifts = Number.isInteger(doc.max_open_drifts) ? doc.max_open_drifts : null;
  const maxOpenPerSurface = Number.isInteger(doc.max_open_per_surface) ? doc.max_open_per_surface : null;
  const defaultMaxAgeDays = Number.isInteger(doc.max_age_days) && doc.max_age_days > 0 ? doc.max_age_days : 14;

  const existing = loadJournalEventsAt(repoRoot, journalDir, todayIso);
  const existingKeys = new Set(existing.events.map((ev) => ev.idempotency_key).filter((k) => typeof k === 'string'));
  const usedIds = new Set(existing.events.map((ev) => ev.event_id).filter((k) => typeof k === 'string'));

  const events = [];
  const skippedExisting = [];
  const skippedAuxiliary = [];
  const errors = [];
  const bySurface = {};
  const tierForKind = (k) => (k === 'bug_fix' || k === 'security_fix' ? 'P0-MVP' : k === 'feature_change' ? 'P1-Consumer' : 'P2-Polish');

  for (let i = 0; i < doc.drifts.length; i++) {
    const d = doc.drifts[i];
    if (!isPlainObject(d)) {
      errors.push(`drifts[${i}] must be a JSON object`);
      continue;
    }
    const driftId = typeof d.id === 'string' && d.id.trim() ? d.id.trim() : `DRIFT-${i + 1}`;
    const capId = normalizeCapId(d.capability_id ?? driftId);
    const kind = typeof d.kind === 'string' && d.kind.trim() ? d.kind.trim() : 'drift';
    const rawMissing = Array.isArray(d.missing_surfaces) ? d.missing_surfaces : [];
    const mappedMissing = [...new Set(rawMissing.map((s) => mapPlatformKey(s)).filter(Boolean))].sort(cmpCodeUnit);
    const auxMissing = rawMissing.filter((s) => !mapPlatformKey(s));
    const originPlat = mapPlatformKey(d.origin_surface) ?? mappedMissing[0] ?? null;

    if (!originPlat || mappedMissing.length === 0) {
      skippedAuxiliary.push({ id: driftId, capability_id: capId, reason: 'no recognized spina platforms in missing_surfaces/origin_surface', auxiliary_surfaces: auxMissing });
      continue;
    }
    for (const pl of mappedMissing) bySurface[pl] = (bySurface[pl] ?? 0) + 1;

    const maxAgeDays = Number.isInteger(d.max_age_days) && d.max_age_days > 0 ? d.max_age_days : defaultMaxAgeDays;
    const rawCreated = typeof d.created_at === 'string' && Number.isFinite(Date.parse(d.created_at)) ? new Date(d.created_at) : nowDate;
    const createdIso = rawCreated.toISOString();
    const dueIso = new Date(rawCreated.getTime() + maxAgeDays * 86400000).toISOString();
    const tier = tierForKind(kind);
    const reasonText = typeof d.reason === 'string' && d.reason.trim() ? d.reason.trim() : `${kind} drift migrated from queue`;
    const summaryRaw = `[${driftId}] ${kind}: ${reasonText}`;
    const summary = summaryRaw.length >= 8 ? summaryRaw.slice(0, 500) : `${summaryRaw} (migrated)`;
    const inputBlobs = {
      'migration:source': 'drift-queue',
      'migration:drift_id': driftId,
      'migration:required_platforms': mappedMissing.join(','),
      ...(auxMissing.length > 0 ? { 'migration:auxiliary_surfaces': auxMissing.sort(cmpCodeUnit).join(',') } : {}),
    };
    const idempKey = computeIdempotencyKey({
      kind: 'ui_change',
      capability_ids: [capId],
      origin_platforms: [originPlat],
      taxonomy: ['structure_layout'],
      input_blobs: inputBlobs,
    });
    if (existingKeys.has(idempKey)) {
      skippedExisting.push(driftId);
      continue;
    }
    const ev = {
      schema_version: 1,
      event_id: uniqueEventId(rawCreated, usedIds),
      idempotency_key: idempKey,
      kind: 'ui_change',
      created_at: createdIso,
      origin_tree_sha: '0'.repeat(40),
      origin_platforms: [originPlat],
      capability_ids: [capId],
      taxonomy: ['structure_layout'],
      spec_refs: [],
      required_platforms: mappedMissing,
      required_by_capability: { [capId]: mappedMissing },
      auto_exempt_platforms: {},
      input_blobs: inputBlobs,
      summary,
      sla_tier: tier,
      due_at: dueIso,
      ...(d.tracking_task_id ? { tracking_ref: `#${String(d.tracking_task_id).replace(/^#/, '')}` } : { tracking_ref: driftId }),
    };
    const vr = validateJournalEventSchema(ev, null, { today: todayIso });
    if (!vr.ok) {
      errors.push(...vr.errors.map((e) => `${driftId}: ${e.code}: ${e.message}`));
      continue;
    }
    existingKeys.add(idempKey);
    events.push(ev);
  }

  const capBreaches = [];
  if (maxOpenDrifts !== null && doc.drifts.length > maxOpenDrifts) {
    capBreaches.push({ kind: 'max_open_drifts', actual: doc.drifts.length, cap: maxOpenDrifts });
  }
  if (maxOpenPerSurface !== null) {
    for (const [pl, count] of Object.entries(bySurface).sort((a, b) => cmpCodeUnit(a[0], b[0]))) {
      if (count > maxOpenPerSurface) {
        capBreaches.push({ kind: 'max_open_per_surface', platform: pl, actual: count, cap: maxOpenPerSurface });
      }
    }
  }

  const reconciled = errors.length === 0 && doc.drifts.length === (events.length + skippedExisting.length + skippedAuxiliary.length);
  if (!reconciled) {
    return {
      ok: false,
      reconciled: false,
      source: 'drift-queue',
      source_drifts: doc.drifts.length,
      baseline_events_count: events.length,
      skipped_existing_events: skippedExisting.length,
      skipped_auxiliary: skippedAuxiliary,
      errors: errors.length > 0 ? errors : [`Reconciliation mismatch: ${events.length}+${skippedExisting.length}+${skippedAuxiliary.length} !== ${doc.drifts.length}`],
    };
  }

  const written = write ? writeJournalEventsPartitioned(repoRoot, journalDir, events) : [];
  return {
    ok: true,
    dry_run: !write,
    source: 'drift-queue',
    reconciled: true,
    source_drifts: doc.drifts.length,
    baseline_events_count: events.length,
    skipped_existing_events: skippedExisting.length,
    skipped_auxiliary: skippedAuxiliary,
    sla_summary: {
      max_open_drifts: maxOpenDrifts,
      max_open_per_surface: maxOpenPerSurface,
      max_age_days: defaultMaxAgeDays,
      by_surface: bySurface,
      cap_breaches: capBreaches,
    },
    written_count: written.length,
    written,
    events_preview: write ? undefined : events.slice(0, 5),
    errors: [],
  };
}

function migrateVariancesMd(repoRoot, {
  fromVariancesMd,
  journalDir = '.spina/journal',
  reviewBy = null,
  write = false,
  now = new Date(),
  platforms = null,
} = {}) {
  const absSrc = path.isAbsolute(fromVariancesMd) ? fromVariancesMd : path.resolve(repoRoot, fromVariancesMd);
  const rootResolved = path.resolve(repoRoot);
  if (absSrc === rootResolved || absSrc.startsWith(rootResolved + path.sep)) {
    try {
      assertNoSymlinkEscape(repoRoot, absSrc);
    } catch (err) {
      return { ok: false, errors: [`${fromVariancesMd}: ${err.message}`] };
    }
  }
  let st;
  try {
    st = fs.lstatSync(absSrc);
  } catch (err) {
    return { ok: false, errors: [`${fromVariancesMd}: cannot stat (${err.message})`] };
  }
  if (st.isSymbolicLink() || !st.isFile()) {
    return { ok: false, errors: [`${fromVariancesMd}: must be a regular non-symlink file`] };
  }
  const mdText = fs.readFileSync(absSrc, 'utf8');
  const sections = parseVariancesMarkdownSections(mdText);

  const nowDate = now instanceof Date ? now : new Date(now);
  const todayIso = nowDate.toISOString().slice(0, 10);
  const resolvedReviewBy = reviewBy ?? addDaysIso(todayIso, 30);
  if (!isStrictIsoDate(resolvedReviewBy)) {
    return { ok: false, errors: [`Invalid --review-by date (expected YYYY-MM-DD): ${JSON.stringify(resolvedReviewBy)}`] };
  }
  const reviewDelta = daysBetweenIso(todayIso, resolvedReviewBy);
  if (reviewDelta < 0 || reviewDelta > MAX_TEMP_VARIANCE_REVIEW_DAYS) {
    return { ok: false, errors: [`--review-by (${resolvedReviewBy}) must be within 0..${MAX_TEMP_VARIANCE_REVIEW_DAYS} days of ${todayIso} (got ${reviewDelta}d)`] };
  }

  const existing = loadJournalEventsAt(repoRoot, journalDir, todayIso);
  const existingKeys = new Set(existing.events.map((ev) => ev.idempotency_key).filter((k) => typeof k === 'string'));
  const usedIds = new Set(existing.events.map((ev) => ev.event_id).filter((k) => typeof k === 'string'));
  const seenCapIds = new Set();
  const events = [];
  const skippedExisting = [];
  const errors = [];
  const fallbackPlatforms = Array.isArray(platforms) && platforms.length > 0 ? platforms : ['macos'];

  for (let i = 0; i < sections.length; i++) {
    const sec = sections[i];
    const tagMatch = sec.heading.match(/\(([A-Z][A-Z0-9_-]{1,24})\)\s*$/);
    const dateMatch = sec.heading.match(/^(\d{4}-\d{2}-\d{2})\b/);
    let baseCap = tagMatch ? normalizeCapId(tagMatch[1]) : normalizeCapId(`VAR-${sec.heading.slice(0, 48)}`);
    let capId = baseCap;
    let suffix = 2;
    while (seenCapIds.has(capId)) {
      capId = `${baseCap.slice(0, 58)}-${suffix++}`;
    }
    seenCapIds.add(capId);

    const originPlats = inferPlatformsFromText(sec.heading, sec.body, fallbackPlatforms);
    const osBoundary = inferOsBoundaryFromText(`${sec.heading}\n${sec.body}`, originPlats);
    const sectionSha = sha256String(`${sec.parent ? `${sec.parent}\n` : ''}${sec.heading}\n---\n${sec.body.replace(/\r\n/g, '\n')}`);
    const eventDate = (dateMatch && isStrictIsoDate(dateMatch[1]))
      ? new Date(`${dateMatch[1]}T00:00:00.000Z`)
      : nowDate;
    const createdIso = eventDate.toISOString();
    const inputBlobs = {
      'migration:source': 'variances-md',
      'migration:section_sha256': sectionSha,
    };
    const taxonomy = ['platform_variance', 'visual_tokens'];
    const idempKey = computeIdempotencyKey({
      kind: 'platform_variance',
      capability_ids: [capId],
      origin_platforms: originPlats,
      taxonomy,
      input_blobs: inputBlobs,
    });
    if (existingKeys.has(idempKey)) {
      skippedExisting.push(capId);
      continue;
    }
    const summaryRaw = sec.parent ? `Variance: ${sec.parent} > ${sec.heading}` : `Variance: ${sec.heading}`;
    const summary = summaryRaw.length >= 8 ? summaryRaw.slice(0, 500) : `${summaryRaw} (migrated)`;
    const ev = {
      schema_version: 1,
      event_id: uniqueEventId(eventDate, usedIds),
      idempotency_key: idempKey,
      kind: 'platform_variance',
      created_at: createdIso,
      origin_tree_sha: '0'.repeat(40),
      origin_platforms: originPlats,
      capability_ids: [capId],
      taxonomy,
      os_boundary: osBoundary,
      capability_scope: 'platform_only',
      permanent: false,
      review_by: resolvedReviewBy,
      input_blobs: inputBlobs,
      summary,
    };
    const vr = validateJournalEventSchema(ev, null, { today: todayIso, capabilityScope: 'platform_only' });
    if (!vr.ok) {
      errors.push(...vr.errors.map((e) => `section[${i}] "${sec.heading}": ${e.code}: ${e.message}`));
      continue;
    }
    existingKeys.add(idempKey);
    events.push(ev);
  }

  const reconciled = errors.length === 0 && sections.length === (events.length + skippedExisting.length);
  if (!reconciled) {
    return {
      ok: false,
      reconciled: false,
      source: 'variances-md',
      source_sections: sections.length,
      baseline_events_count: events.length,
      skipped_existing_events: skippedExisting.length,
      errors: errors.length > 0 ? errors : [`Reconciliation mismatch: ${events.length}+${skippedExisting.length} !== ${sections.length}`],
    };
  }

  const written = write ? writeJournalEventsPartitioned(repoRoot, journalDir, events) : [];
  return {
    ok: true,
    dry_run: !write,
    source: 'variances-md',
    reconciled: true,
    source_sections: sections.length,
    baseline_events_count: events.length,
    skipped_existing_events: skippedExisting.length,
    review_by: resolvedReviewBy,
    written_count: written.length,
    written,
    events_preview: write ? undefined : events.slice(0, 5),
    errors: [],
  };
}

/** Migrate a monolithic ledger, drift queue, or variances Markdown doc into sharded manifests / append-only journal events. */
export function runMigrate(repoRoot, {
  fromMochieLedger = null,
  fromCapabilityLedger = null,
  fromDriftQueue = null,
  fromVariancesMd = null,
  outDir = 'contracts/capabilities',
  journalDir = '.spina/journal',
  reviewBy = null,
  platforms = null,
  emitBaselineJournal = true,
  write = false,
  now = new Date(),
} = {}) {
  const chosen = [
    fromMochieLedger ? 'mochie' : null,
    fromCapabilityLedger ? 'capability' : null,
    fromDriftQueue ? 'drift-queue' : null,
    fromVariancesMd ? 'variances-md' : null,
  ].filter(Boolean);
  if (chosen.length === 0) {
    return { ok: false, errors: ['spina migrate requires one of --from-mochie-ledger, --from-capability-ledger, --from-drift-queue, or --from-variances-md'] };
  }
  if (chosen.length > 1) {
    return { ok: false, errors: ['Specify only one migration source flag (--from-mochie-ledger, --from-capability-ledger, --from-drift-queue, or --from-variances-md)'] };
  }
  if (fromDriftQueue) {
    return migrateDriftQueue(repoRoot, { fromDriftQueue, journalDir, write, now });
  }
  if (fromVariancesMd) {
    return migrateVariancesMd(repoRoot, { fromVariancesMd, journalDir, reviewBy, write, now, platforms });
  }
  const srcPath = fromMochieLedger ?? fromCapabilityLedger;
  const absSrc = path.isAbsolute(srcPath) ? srcPath : path.resolve(repoRoot, srcPath);
  const loaded = readJsonSafe(absSrc, srcPath, { requireObject: false });
  if (!loaded.ok) return { ok: false, errors: [loaded.error] };

  const res = fromMochieLedger
    ? extractMochieCapabilities(loaded.value)
    : extractClavigerCapabilities(loaded.value);
  if (!res.ok) return { ok: false, errors: [res.error] };

  // Strict reconciliation invariant: zero dropped capabilities or cells.
  const seen = new Set();
  const dedupErrors = [];
  const manifestErrors = [];
  for (const m of res.manifests) {
    if (seen.has(m.id)) dedupErrors.push(`Reconciliation failed: duplicate normalized capability id "${m.id}"`);
    seen.add(m.id);
    validateCapabilityManifest(m, `${outDir}/${m.id}.json`, null, manifestErrors);
  }
  const skippedCount = res.skipped_inapplicable.length;
  const reconciled = (
    res.source_caps === res.emitted_caps + skippedCount
    && res.source_cells === res.emitted_cells
    && dedupErrors.length === 0
    && manifestErrors.length === 0
  );
  if (!reconciled) {
    return {
      ok: false,
      reconciled: false,
      source_caps: res.source_caps,
      emitted_caps: res.emitted_caps,
      skipped_inapplicable: res.skipped_inapplicable,
      source_cells: res.source_cells,
      emitted_cells: res.emitted_cells,
      errors: [
        ...dedupErrors,
        ...manifestErrors,
        `Reconciliation mismatch: caps ${res.emitted_caps}+${skippedCount}/${res.source_caps}, cells ${res.emitted_cells}/${res.source_cells}`,
      ],
    };
  }

  const written = [];
  const baselineEvents = [];
  let skippedExistingEvents = 0;
  const nowDate = now instanceof Date ? now : new Date(now);
  const sourceName = fromMochieLedger ? 'mochie-ledger' : 'capability-ledger';
  const existingKeys = new Set();
  const existingOpenByCap = new Map();
  const closedCountByCap = new Map();
  if (emitBaselineJournal) {
    const existing = loadJournalEventsAt(repoRoot, journalDir, nowDate.toISOString().slice(0, 10));
    for (const ev of existing.events) {
      if (typeof ev.idempotency_key === 'string') existingKeys.add(ev.idempotency_key);
    }
    // Deduplicate against currently OPEN obligations (NOT closed history) so reopened platforms emit fresh obligations.
    const proj = projectJournal(repoRoot, { platforms: ALL_PLATFORMS, journal: { dir: journalDir } }, { events: existing.events, now: nowDate });
    for (const o of proj.open_obligations) {
      if (!existingOpenByCap.has(o.capability_id)) existingOpenByCap.set(o.capability_id, new Set());
      existingOpenByCap.get(o.capability_id).add(o.platform);
    }
    for (const c of proj.closed_obligations) {
      closedCountByCap.set(c.capability_id, (closedCountByCap.get(c.capability_id) ?? 0) + 1);
    }
  }
  // Build deterministic baseline ui_change events per capability with open drifts (preserving exact platform obligations,
  // emitting only currently uncovered delta platforms on reruns so changed or reopened ledgers never silently drop obligations).
  const driftsByCap = new Map();
  for (const d of res.open_drifts) {
    if (!ALL_PLATFORMS.includes(d.platform)) continue;
    if (!driftsByCap.has(d.capability_id)) driftsByCap.set(d.capability_id, new Set());
    driftsByCap.get(d.capability_id).add(d.platform);
  }
  if (emitBaselineJournal) {
    for (const [capId, platSet] of [...driftsByCap.entries()].sort((a, b) => cmpCodeUnit(a[0], b[0]))) {
      const openPlats = existingOpenByCap.get(capId) ?? new Set();
      const reqPlats = [...platSet].filter((pl) => !openPlats.has(pl)).sort(cmpCodeUnit);
      if (reqPlats.length === 0) {
        skippedExistingEvents++;
        continue;
      }
      const originPlats = [reqPlats[0]];
      const closedEpoch = closedCountByCap.get(capId) ?? 0;
      const inputBlobs = {
        'migration:source': sourceName,
        'migration:required_platforms': reqPlats.join(','),
        ...(closedEpoch > 0 ? { 'migration:reopen_epoch': String(closedEpoch) } : {}),
      };
      const idempKey = computeIdempotencyKey({
        kind: 'ui_change',
        capability_ids: [capId],
        origin_platforms: originPlats,
        taxonomy: ['structure_layout'],
        input_blobs: inputBlobs,
      });
      if (existingKeys.has(idempKey)) {
        skippedExistingEvents++;
        continue;
      }
      const evId = generateEventId(nowDate);
      const ev = {
        schema_version: 1,
        event_id: evId,
        idempotency_key: idempKey,
        kind: 'ui_change',
        created_at: nowDate.toISOString(),
        origin_tree_sha: '0'.repeat(40),
        origin_platforms: originPlats,
        capability_ids: [capId],
        taxonomy: ['structure_layout'],
        spec_refs: [],
        required_platforms: reqPlats,
        required_by_capability: { [capId]: reqPlats },
        auto_exempt_platforms: {},
        input_blobs: inputBlobs,
        summary: `Baseline open drift migrated for ${capId} (${reqPlats.join(', ')})`,
        sla_tier: 'P1-Consumer',
      };
      existingKeys.add(idempKey);
      baselineEvents.push(ev);
    }
  }
  if (write) {
    const outAbs = path.isAbsolute(outDir) ? outDir : path.join(repoRoot, outDir);
    if (outAbs.startsWith(path.resolve(repoRoot) + path.sep)) {
      assertNoSymlinkEscape(repoRoot, outAbs);
    }
    fs.mkdirSync(outAbs, { recursive: true });
    for (const m of res.manifests) {
      const target = path.join(outAbs, `${m.id}.json`);
      const nextContent = JSON.stringify(m, null, 2) + '\n';
      if (fs.existsSync(target) && fs.readFileSync(target, 'utf8') === nextContent) continue;
      writeFileAtomicExcl(target, nextContent);
      written.push(path.relative(repoRoot, target).split(path.sep).join('/'));
    }
    if (emitBaselineJournal && baselineEvents.length > 0) {
      const ym = `${nowDate.toISOString().slice(0, 7)}`;
      const jAbs = path.isAbsolute(journalDir) ? path.join(journalDir, ym) : path.join(repoRoot, journalDir, ym);
      if (jAbs.startsWith(path.resolve(repoRoot) + path.sep)) {
        assertNoSymlinkEscape(repoRoot, jAbs);
      }
      fs.mkdirSync(jAbs, { recursive: true });
      for (const ev of baselineEvents) {
        const target = path.join(jAbs, `${ev.event_id}.json`);
        writeFileAtomicExcl(target, JSON.stringify(ev, null, 2) + '\n');
        written.push(path.relative(repoRoot, target).split(path.sep).join('/'));
      }
    }
  }

  return {
    ok: true,
    dry_run: !write,
    source: sourceName,
    reconciled: true,
    source_caps: res.source_caps,
    emitted_caps: res.emitted_caps,
    skipped_inapplicable: res.skipped_inapplicable,
    source_cells: res.source_cells,
    emitted_cells: res.emitted_cells,
    shipped_cells: res.shipped_cells,
    open_drifts_count: res.open_drifts.length,
    open_drifts: res.open_drifts,
    baseline_events_count: baselineEvents.length,
    skipped_existing_events: skippedExistingEvents,
    written_count: written.length,
    written,
    manifests_preview: write ? undefined : res.manifests.slice(0, 5),
    all_manifests: write ? undefined : res.manifests,
    errors: [],
  };
}
