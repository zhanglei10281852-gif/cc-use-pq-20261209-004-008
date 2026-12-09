import assert from 'node:assert/strict';
import { mkdtemp, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { dispatch } from './visit.js';

const directory = await mkdtemp(join(tmpdir(), 'visit-witness-accept-'));
const run = (command, ...args) => dispatch([command, '--cabinet', directory, ...args]);

function synopsis(report) {
  return {
    id: report.id,
    digest: report.origin.elfSha256,
    receipt: report.capture,
    status: report.review.status,
    visits: report.review.visits.map(({ visit, result, window, issues, witnesses }) => ({
      visit, result, cutoff: window?.deadline, arrived: witnesses.arrival?.tick,
      confirmed: witnesses.confirmation?.tick, issues: issues.map(({ code }) => code),
    })),
  };
}

try {
  const reports = [];
  for (const situation of ['routine', 'revoked', 'unconfirmed', 'late', 'parallel']) {
    const evidence = await run('collect', '--id', situation, '--situation', situation);
    assert.equal(evidence.capture.exitCode, 0);
    assert.ok(evidence.capture.size > 0 && evidence.capture.size % 32 === 0);
    reports.push(evidence);
  }
  const [routine, revoked, unconfirmed, late, parallel] = reports;
  assert.equal(routine.review.status, 'confirmed');
  assert.equal(revoked.review.status, 'outside-authority');
  assert.equal(unconfirmed.review.status, 'needs-evidence');
  assert.equal(late.review.visits[0].issues[0].code, 'after-cutoff-arrive');
  assert.deepEqual(parallel.review.visits.map(({ result }) => result), ['confirmed', 'needs-evidence']);
  assert.equal(new Set(reports.map(({ origin }) => origin.elfSha256)).size, 1);
  assert.equal(routine.review.visits[0].witnesses.arrival.tick, revoked.review.visits[0].witnesses.arrival.tick);
  const reopened = await run('review', '--id', 'revoked');
  assert.deepEqual(reopened.review, revoked.review);
  const record = await run('tape', '--id', 'parallel', '--visit', '42');
  assert.equal(record.selectedVisitFound, true);
  assert.ok(record.physical.items.find(({ kind }) => kind === 'arrive'));
  assert.ok(record.reconstructed[0].outOfArrivalOrder.some(({ kind }) => kind === 'close') ||
    record.reconstructed[0].sorted.at(-1).kind === 'close');
  const comparison = await run('compare', '--a', 'routine', '--b', 'revoked');
  assert.equal(comparison.comparison, 'different-findings');
  const rerun = await run('reproduce', '--id', 'routine');
  assert.equal(rerun.result, 'same-findings');
  await assert.rejects(run('collect', '--id', 'routine', '--situation', 'late'), { code: 'CONFLICT' });
  const physicalFiles = await readdir(directory);
  assert.ok(physicalFiles.every((path) => path.endsWith('.json')));
  const arrivedFrame = revoked.review.visits[0].witnesses.arrival.frame;
  const proof = await run('frame', '--id', 'revoked', '--number', String(arrivedFrame));
  assert.equal(proof.decision.assessment, 'expired');
  assert.ok(proof.decision.affected.includes('after-revocation-arrive'));
  const source = await run('sources', '--id', 'parallel');
  assert.equal(source.sources.find(({ actor }) => actor === 'terminal').clockOrderMatchesReceipt, false);

  // Shared duty terminal: one physical sighting for two adjacent trials.
  const shared = ['contested', 'resolved', 'twin'];
  for (const situation of shared) {
    const evidence = await run('collect', '--id', situation, '--situation', situation);
    assert.equal(evidence.capture.exitCode === 0, true);
    const swapped = await run('collect', '--id', situation + '-swap', '--situation', situation, '--order', 'swapped');
    assert.equal(swapped.order, 'swapped');
    assert.deepEqual(swapped.review.visits.map(({ result }) => result),
      evidence.review.visits.map(({ result }) => result));
  }

  const qualified = await run('qualify', '--anchor', 'routine');
  assert.equal(qualified.result, 'qualified-for-fixture');

  const contested = await run('review', '--id', 'contested');
  assert.equal(contested.review.attribution.state, 'contested');
  assert.deepEqual(contested.review.counts, { confirmed: 0, outsideAuthority: 0, needsEvidence: 2 });
  assert.ok(contested.review.visits.every(({ issues }) =>
    issues.some(({ code }) => code === 'unattributed-shared-sighting')));
  const resolved = await run('review', '--id', 'resolved');
  assert.deepEqual(resolved.review.visits.map(({ result }) => result), ['needs-evidence', 'confirmed']);
  assert.equal(resolved.review.attribution.sightings[0].ownerVisit, 42);
  const trail = await run('attribution', '--id', 'resolved');
  assert.equal(trail.ledgerState, 'all-attributed');
  assert.equal(trail.sightings[0].binding.frame, resolved.review.attribution.sightings[0].binding.frame);
  const pending = trail.visits.find((entry) => entry.visit === 41);
  assert.ok(pending.pendingReasons.some(({ code }) => code === 'sighting-attributed-elsewhere'));
  assert.equal(pending.authority.ticket, 91);
  const twin = await run('review', '--id', 'twin');
  assert.deepEqual(twin.review.visits.map(({ result }) => result), ['confirmed', 'confirmed']);
  assert.equal(new Set(twin.review.attribution.sightings.map(({ code }) => code)).size, 2);
  const orderContrast = await run('compare', '--a', 'contested', '--b', 'contested-swap');
  assert.equal(orderContrast.comparison, 'same-findings');
  const replayResolved = await run('reproduce', '--id', 'resolved-swap');
  assert.equal(replayResolved.result, 'same-findings');

  console.log(JSON.stringify({ proof, source, qualified, compiledArtifacts: await dispatch(['artifact']), reports: reports.map(synopsis),
    contrast: comparison.reports.map(({ visit, changed }) => ({ visit, changed })),
    reconstruction: record, reproduced: { sameFindings: rerun.result, samePhysicalBytes: rerun.rawMatch },
    sharedTerminal: {
      contested: contested.review.attribution.state,
      resolved: resolved.review.visits.map(({ visit, result }) => ({ visit, result })),
      twinOwners: twin.review.attribution.sightings.map(({ code, ownerVisit }) => ({ code, ownerVisit })),
      orderInvariant: orderContrast.comparison,
      attributionTrail: { ledger: trail.ledgerState, pendingVisit: pending.visit },
    } }));
} finally {
  await rm(directory, { recursive: true, force: true });
}
