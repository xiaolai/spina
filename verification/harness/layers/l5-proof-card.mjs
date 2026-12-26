/**
 * Layer 5 — Deterministic 1-page Markdown Proof Card renderer.
 * Renders strictly from canonical scorecard.json (zero hand-edited prose counts).
 */

export function renderProofCard(sc) {
  const lines = [
    '# Spina 5-Layer Verification Proof Card',
    '',
    `- **Overall Verdict:** \`${sc.overall_verdict}\``,
    `- **Commit HEAD:** \`${sc.spina_head_sha}\` (dirty: \`${sc.spina_dirty}\`)`,
    `- **Host:** \`${sc.host_platform}\` | **Seed:** \`${sc.seed}\` | **Fuzz Cases:** \`${sc.fuzz_cases}\``,
    `- **Canonical Digest:** \`${sc.canonical_digest_sha256}\``,
    `- **Input SHA-256:** \`${sc.input_sha256}\``,
    ...(sc.determinism && !sc.determinism.ok ? [`- **Determinism:** \`FAIL\` — ${sc.determinism.reason}`] : []),
    '',
    '## Layer Verdict Matrix',
    '',
    '| Layer | Name | Status | Counts |',
    '|---|---|---|---|',
  ];

  for (const [k, l] of Object.entries(sc.layers)) {
    const c = l.counts ?? {};
    const summary = Object.entries(c).map(([ck, cv]) => `${ck}=${cv}`).join(', ');
    lines.push(`| ${k} | ${l.name} | \`${l.status}\` | ${summary} |`);
  }

  lines.push('', '## Toolchain Inventory', '', '| Tool | Status | Version |', '|---|---|---|');
  for (const [name, info] of Object.entries(sc.toolchains?.tools ?? {}).sort()) {
    lines.push(`| \`${name}\` | \`${info.status}\` | ${info.version ?? '—'} |`);
  }

  const l1 = sc.layers.L1;
  if (l1) {
    const unprov = l1.cells.filter((c) => c.status === 'UNPROVISIONED');
    const fails = l1.cells.filter((c) => c.status === 'FAIL');
    if (fails.length > 0) {
      lines.push('', '## Layer 1 Failures', '');
      for (const f of fails.slice(0, 12)) lines.push(`- \`${f.profile}\` · \`${f.artifact}\` (\`${f.validator}\`): ${(f.detail ?? '').split('\n')[0]}`);
    }
    if (unprov.length > 0) {
      lines.push('', '## Unprovisioned Cells (Never Counted as PASS)', '');
      const uniq = [...new Set(unprov.map((u) => `\`${u.validator}\` (${u.detail ?? u.artifact})`))];
      for (const u of uniq) lines.push(`- AMBER \`UNPROVISIONED\`: ${u}`);
    }
  }

  const l2 = sc.layers.L2;
  if (l2) {
    lines.push('', '## Layer 2 Fuzzing', '');
    lines.push(`- Cases: \`${l2.counts.passed}/${l2.counts.total}\` passed · Crashes: \`${l2.counts.crashes}\` · Non-idempotent: \`${l2.counts.non_idempotent}\` · Order drift: \`${l2.counts.order_drift}\` · Compiler batch failures: \`${l2.counts.compiler_failures}\` · Oracle divergences: \`${l2.counts.oracle_divergences}\``);
    for (const f of (l2.failures ?? []).slice(0, 8)) {
      lines.push(`- Repro \`${f.kind}#${f.id}\` (${f.property}): \`${String(f.reason).slice(0, 160)}\``);
    }
  }

  const l3 = sc.layers.L3;
  if (l3) {
    lines.push('', '## Layer 3 Red-Team Evasion', '');
    lines.push(`- Attacks caught: \`${l3.counts.attacks_caught}/${l3.counts.attacks_total}\` (escaped: \`${l3.counts.attacks_escaped}\`) · False positives: \`${l3.counts.fp_triggered}/${l3.counts.fp_total}\``);
    for (const e of (l3.results ?? []).filter((r) => r.status === 'ESCAPED' || r.status === 'FALSE_POSITIVE')) {
      lines.push(`- \`${e.status}\` **${e.id}** (\`${e.invariant}\`): ${e.title}`);
    }
  }

  const l4 = sc.layers.L4;
  if (l4) {
    lines.push('', '## Layer 4 Real-Repo Shadow Dry-Run', '');
    lines.push(`- \`source_repos_mutated\`: \`${l4.source_repos_mutated}\``);
    for (const r of l4.reports ?? []) {
      if (r.status === 'UNPROVISIONED') { lines.push(`- **${r.name}**: \`UNPROVISIONED\` (${r.reason ?? 'unavailable'})`); continue; }
      if (!r.probe_b_guards) { lines.push(`- **${r.name}**: \`${r.status}\` (${r.reason ?? 'no guard probe data'})`); continue; }
      const g = r.probe_b_guards;
      lines.push(`- **${r.name}** (\`${(r.source_head_sha ?? 'no-git').slice(0, 12)}\`): copied=${r.copy_stats?.files_copied ?? 'n/a'}, env_excl=${r.copy_stats?.excluded_env_count ?? 'n/a'}, contract_gaps=${r.probe_a_contracts?.gaps?.length ?? 'n/a'}, ratchet=${g.one_owner_ratchet?.count ?? 'n/a'}, rt=${g.rt_and_wiring?.count ?? 'n/a'}, boundary=${g.platform_boundary?.count ?? 'n/a'}, forks=${g.forked_generators?.length ?? 'n/a'}`);
    }
  }

  const execLabel = sc.executor_verified === true && sc.executor
    ? `${sc.executor} (receipt-verified)`
    : (sc.executor ? `unverified local run (claimed: ${sc.executor})` : 'unverified local scorecard (run.mjs self-run — NOT an independent sign-off)');
  lines.push('', '## Independent Sign-Off', '', `- Status: \`${execLabel}\` — independent Atia receipt verification is required before sign-off.`, '- Verified `spina_head_sha == HEAD` and zero `UNPROVISIONED -> PASS` inflation: `[ ]`', '');
  return lines.join('\n');
}
