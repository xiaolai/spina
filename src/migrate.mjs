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
import { ALL_PLATFORMS } from './constants.mjs';
import { assertNoSymlinkEscape, cmpCodeUnit } from './hash.mjs';
import { computeIdempotencyKey, generateEventId, loadJournalEvents, projectJournal } from './journal.mjs';
import { validateCapabilityManifest } from './ownership.mjs';
import { isPlainObject, readJsonSafe, writeFileAtomicExcl } from './utils.mjs';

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

/** Migrate a monolithic ledger to sharded `contracts/capabilities/<ID>.json` + baseline journal open-drift events. */
export function runMigrate(repoRoot, {
  fromMochieLedger = null,
  fromCapabilityLedger = null,
  outDir = 'contracts/capabilities',
  journalDir = '.spina/journal',
  emitBaselineJournal = true,
  write = false,
  now = new Date(),
} = {}) {
  const srcPath = fromMochieLedger ?? fromCapabilityLedger;
  if (!srcPath) {
    return { ok: false, errors: ['spina migrate requires --from-mochie-ledger <path> or --from-capability-ledger <path>'] };
  }
  if (fromMochieLedger && fromCapabilityLedger) {
    return { ok: false, errors: ['Specify only one of --from-mochie-ledger or --from-capability-ledger'] };
  }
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
    const existing = loadJournalEvents(repoRoot, { journal: { dir: journalDir } });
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
