import assert from 'node:assert/strict';
import { chmod, mkdtemp, mkdir, readFile, readdir, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { confirmArtifact, fingerprint, withTerminal } from '../native/artifact.js';
import { runTerminal } from '../native/collection.js';
import { auditTape } from '../review/findings.js';
import { deliveryBreakdown, explainFrame } from '../review/proofs.js';
import { attributionReport } from '../review/attribution-report.js';
import { Cabinet } from '../ledger/cabinet.js';
import { contrastEvidence } from '../ledger/contrast.js';
import { decodeEvidence, encodeEvidence, prepareEvidence } from '../ledger/envelope.js';
import { qualify } from '../ledger/qualification.js';
import { sha256 } from '../lib/contract.js';
import { extractFrames } from '../wire/extract.js';

const fixtures = new Map();
const swappedFixtures = new Map();
const conditions = ['routine', 'revoked', 'unconfirmed', 'late', 'parallel'];
const sharedConditions = ['contested', 'resolved', 'twin'];
const stamp = '2026-12-09T00:00:00.000Z';
let term;
let release;
let lifetime;

before(async () => {
  const ready = Promise.withResolvers();
  const closed = Promise.withResolvers();
  release = closed.resolve;
  lifetime = withTerminal(async (workspace) => {
    term = workspace;
    await Promise.all(conditions.map(async (condition) => {
      const run = await runTerminal(term, condition);
      fixtures.set(condition, run);
    }));
    await Promise.all(sharedConditions.map(async (condition) => {
      fixtures.set(condition, await runTerminal(term, condition));
      swappedFixtures.set(condition, await runTerminal(term, condition, { order: 'swapped' }));
    }));
    ready.resolve();
    await closed.promise;
  });
  lifetime.catch(ready.reject);
  await ready.promise;
});

after(async () => {
  release?.();
  await lifetime;
});

function provisional(condition, id = condition) {
  return prepareEvidence({ id, situation: condition, artifact: term.artifact, run: fixtures.get(condition), recordedAt: stamp });
}

async function isolated(callback) {
  const root = await mkdtemp(join(tmpdir(), 'visit-evidence-tests-'));
  try {
    await callback(new Cabinet(join(root, 'cabinet')), root);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

test('controlled native children emit different evidence in the same compiled executable', () => {
  for (const condition of conditions) {
    const run = fixtures.get(condition);
    assert.equal(run.capture.exitCode, 0);
    assert.equal(run.capture.size, run.raw.length);
    assert.equal(run.capture.size, run.tape.physicalFrames * 32);
    assert.ok(run.capture.wallMs >= 0 && run.capture.wallMs < 2000);
    assert.equal(run.tape.end.kind, 'end');
    assert.equal(run.tape.records[0].actor, 'office');
  }
  const totals = conditions.map((condition) => auditTape(fixtures.get(condition).tape).counts);
  assert.deepEqual(totals, [
    { confirmed: 1, outsideAuthority: 0, needsEvidence: 0 },
    { confirmed: 0, outsideAuthority: 1, needsEvidence: 0 },
    { confirmed: 0, outsideAuthority: 0, needsEvidence: 1 },
    { confirmed: 0, outsideAuthority: 1, needsEvidence: 0 },
    { confirmed: 1, outsideAuthority: 0, needsEvidence: 1 },
  ]);
  const normal = fixtures.get('routine').tape;
  const revoked = fixtures.get('revoked').tape;
  assert.equal(normal.records.find(({ kind }) => kind === 'arrive').tick, revoked.records.find(({ kind }) => kind === 'arrive').tick);
  assert.equal(revoked.records.find(({ kind }) => kind === 'revoke').tick, 300);
});

test('reproducible build matches the independent GNU note implementation, including across paths', async () => {
  const verified = await confirmArtifact(term.artifact);
  assert.equal(verified.gnuBuildId, term.artifact.buildId);
  assert.equal(verified.digest, term.artifact.sha256);
  const raw = await readFile(term.artifact.path);
  assert.equal(raw.subarray(0, 4).toString('hex'), '7f454c46');
  await withTerminal(({ artifact }) => {
    assert.notEqual(artifact.stat.ino, term.artifact.stat.ino);
    assert.equal(artifact.buildId, term.artifact.buildId);
    assert.equal(artifact.sha256, term.artifact.sha256);
  });
});

test('rejects replacement executables, unsupported query mode and excessive capture deadlines', async () => {
  await assert.rejects(runTerminal(term, 'arbitrary'), { code: 'INPUT' });
  await assert.rejects(runTerminal(term, 'routine', { timeoutMs: 20_000 }), { code: 'INPUT' });
  await withTerminal(async (isolatedWorkspace) => {
    const path = isolatedWorkspace.artifact.path;
    await chmod(path, 0o700);
    await writeFile(path, Buffer.alloc(64));
    await assert.rejects(fingerprint(path), { code: 'BUILD', message: /ELF/ });
    await assert.rejects(runTerminal(isolatedWorkspace, 'routine'), { code: 'CAPTURE', message: /changed/ });
  });
  const recovered = await runTerminal(term, 'routine');
  assert.equal(auditTape(recovered.tape).status, 'confirmed');
});

test('archive check validates outer integrity, logical evidence and lossless fragment extraction', () => {
  const body = provisional('routine');
  const encoded = encodeEvidence(body);
  const restored = decodeEvidence(encoded, 'routine');
  assert.deepEqual(restored.body, body);
  assert.equal(sha256(fixtures.get('routine').raw), restored.body.tapeSha256);
  const exportResult = extractFrames(restored.body, restored.tape, { first: 2, last: 4 });
  const exact = fixtures.get('routine').raw.subarray(32, 128);
  assert.equal(exportResult.view, 'fragment');
  assert.equal(exportResult.extent.length, 96);
  assert.equal(exportResult.sha256, sha256(exact));
  assert.deepEqual(Buffer.from(exportResult.base64, 'base64'), exact);
  const whole = extractFrames(body, restored.tape, { first: 1, last: restored.tape.physicalFrames });
  assert.equal(whole.view, 'entire-tape');
  assert.equal(whole.sha256, body.tapeSha256);
  assert.equal(whole.records.at(-1).kind, 'end');
  assert.throws(() => extractFrames(body, restored.tape, { first: 1, last: 500 }), { code: 'INPUT' });
  const changed = JSON.parse(encoded);
  changed.body.recordedAt = '2026-12-09T00:00:01.000Z';
  assert.throws(() => decodeEvidence(JSON.stringify(changed), 'routine'), { code: 'ARCHIVE', message: /digest/ });
  assert.throws(() => decodeEvidence(encoded, 'other'), { code: 'ARCHIVE', message: /identity/ });
  const claimed = structuredClone(body);
  claimed.review.status = 'outside-authority';
  assert.throws(() => encodeEvidence(claimed), { code: 'ARCHIVE', message: /Recorded findings/ });
  assert.throws(() => encodeEvidence({ ...body, tapeBase64: 'AB==' }), { code: 'ARCHIVE', message: /canonical/ });
});

test('a revocation cite is recovered from combined archived evidence, not from the arrival alone', () => {
  const body = provisional('revoked');
  const restored = decodeEvidence(encodeEvidence(body), 'revoked');
  const position = body.review.visits[0].witnesses.arrival.frame;
  const report = explainFrame(body, restored.tape, position);
  assert.equal(report.executed.kind, 'arrive');
  assert.equal(report.executed.bytes.length, 64);
  assert.equal(report.scopeAtEvent.authority, 'expired');
  assert.equal(report.scopeAtEvent.cutoff, 300);
  assert.ok(report.scopeAtEvent.available.some(({ kind, tick }) => kind === 'revoked' && tick === 300));
  assert.deepEqual(report.decision.affected, ['after-revocation-arrive']);
  assert.equal(report.decision.role, 'arrival');
  assert.ok(report.related.some(({ actor, tick }) => actor === 'office' && tick === 300));
  const end = explainFrame(body, restored.tape, restored.tape.end.frame);
  assert.equal(end.declaredVisits, 1);
  assert.deepEqual(explainFrame(body, restored.tape, 100), { found: false, frame: 100 });
  const parallel = provisional('parallel');
  const breakdown = deliveryBreakdown(parallel, fixtures.get('parallel').tape, { visit: 42 });
  assert.equal(breakdown.result, 'needs-evidence');
  assert.equal(breakdown.sources.some(({ actor }) => actor === 'witness'), false);
  assert.equal(breakdown.sources.find(({ actor }) => actor === 'terminal').records, 2);
});

test('cabinet uses one durable winner for same ID, keeps malformed entries visible and sticks to its directory', async () => {
  await isolated(async (cabinet, root) => {
    assert.deepEqual(await cabinet.list(), { items: [], next: null });
    await assert.rejects(cabinet.get('missing'), { code: 'NOT_FOUND' });
    const candidates = await Promise.allSettled([cabinet.put(provisional('routine', 'one')),
      cabinet.put(provisional('revoked', 'one'))]);
    assert.equal(candidates.filter(({ status }) => status === 'fulfilled').length, 1);
    const conflict = candidates.find(({ status }) => status === 'rejected');
    assert.equal(conflict.reason.code, 'CONFLICT');
    const kept = await cabinet.get('one');
    assert.deepEqual(kept.body, candidates.find(({ status }) => status === 'fulfilled').value);
    assert.deepEqual(await readdir(cabinet.path), ['one.json']);
    await writeFile(join(cabinet.path, 'bad.json'), '{');
    await symlink(join(cabinet.path, 'one.json'), join(cabinet.path, 'alias.json'));
    await writeFile(join(cabinet.path, '.pending-test'), 'incomplete');
    const first = await cabinet.list({ limit: 2 });
    assert.deepEqual(first.items, [{ id: 'alias', unreadable: 'STORE' }, { id: 'bad', unreadable: 'ARCHIVE' }]);
    assert.equal(first.next, 'bad');
    const second = await cabinet.list({ limit: 2, after: first.next });
    assert.equal(second.next, null);
    assert.deepEqual(second.items.map(({ id }) => id), ['one']);
    await mkdir(join(root, 'other'));
    const link = join(root, 'linked');
    await symlink(join(root, 'other'), link);
    await assert.rejects(new Cabinet(link).put(provisional('routine')), { code: 'STORE' });
  });
});

test('qualification separates exact replays from evidence, wrong verdicts and incomplete scans', async () => {
  await isolated(async (cabinet) => {
    for (const situation of conditions) await cabinet.put(provisional(situation));
    await cabinet.put(provisional('routine', 'zz-repeat'));
    const results = await qualify(cabinet, 'routine');
    // The three shared-terminal control slots have no evidence in this cabinet yet.
    assert.equal(results.result, 'incomplete');
    assert.equal(results.collection.scanned, 6);
    assert.deepEqual(results.controls[0].identicalTapes, [{ id: 'zz-repeat', sameAs: 'routine' }]);
    assert.deepEqual(results.controls.find(({ situation }) => situation === 'parallel').supporting[0].outcomes,
      ['confirmed', 'needs-evidence']);
    assert.deepEqual(results.controls.filter(({ situation }) => sharedConditions.includes(situation))
      .map((slot) => slot.supporting.length), [0, 0, 0]);
    const limited = await qualify(cabinet, 'routine', { maxRecords: 2 });
    assert.equal(limited.result, 'undetermined');
    assert.equal(limited.collection.complete, false);
    const contradiction = { ...provisional('routine', 'new-case'), situation: 'revoked' };
    await cabinet.put(contradiction);
    const reconsidered = await qualify(cabinet, 'routine');
    assert.equal(reconsidered.result, 'needs-review');
    assert.deepEqual(reconsidered.controls.find(({ situation }) => situation === 'revoked').contradicted[0].outcomes,
      ['confirmed']);
    await writeFile(join(cabinet.path, 'damaged.json'), 'broken');
    const incomplete = await qualify(cabinet, 'routine');
    assert.equal(incomplete.result, 'undetermined');
    assert.deepEqual(incomplete.unreadable, [{ id: 'damaged', reason: 'ARCHIVE' }]);
  });
});

test('different build observations can be read but cannot be reported as equivalent', () => {
  const one = provisional('routine');
  const two = provisional('revoked');
  const delta = contrastEvidence(one, two);
  assert.equal(delta.comparison, 'different-findings');
  assert.deepEqual(delta.reports[0].changed, ['result', 'window', 'issues']);
  assert.equal(delta.reports[0].current.observed.arrival, delta.reports[0].previous.observed.arrival);
  two.origin.buildId = 'a0'.repeat(20);
  assert.deepEqual(contrastEvidence(one, two).mismatches, ['executable']);
});

test('shared terminal: one sighting cannot complete two visits before a distinguishing record exists', () => {
  const contested = auditTape(fixtures.get('contested').tape);
  assert.equal(contested.attribution.state, 'contested');
  assert.equal(contested.attribution.sightingCount, 1);
  assert.equal(contested.attribution.attributedCount, 0);
  assert.deepEqual(contested.counts, { confirmed: 0, outsideAuthority: 0, needsEvidence: 2 });
  for (const visit of contested.visits) {
    assert.equal(visit.result, 'needs-evidence');
    assert.equal(visit.attribution.contested, true);
    assert.ok(visit.issues.some(({ code }) => code === 'unattributed-shared-sighting'));
    assert.ok(visit.witnesses.arrival && visit.witnesses.departure && visit.window);
  }
  const sighting = contested.attribution.sightings[0];
  assert.deepEqual(sighting.candidates.map(({ visit }) => visit), [41, 42]);
});

test('shared terminal: a later on-site binding confirms only the matching visit and keeps the other reviewable', () => {
  const resolved = auditTape(fixtures.get('resolved').tape);
  assert.equal(resolved.attribution.state, 'all-attributed');
  const [first, second] = resolved.visits;
  assert.equal(second.result, 'confirmed');
  assert.equal(second.attribution.state, 'attributed');
  assert.equal(second.attribution.ownedSighting.tick, 560);
  assert.deepEqual(second.issues, []);
  assert.equal(first.result, 'needs-evidence');
  assert.ok(first.issues.some(({ code }) => code === 'sighting-attributed-elsewhere'));
  // The pending visit retains its own authority and observations for a separate re-check.
  assert.equal(first.window.ticket, 91);
  assert.equal(first.witnesses.arrival.tick, 430);
  assert.equal(first.attribution.ownedSighting, null);

  const body = prepareEvidence({ id: 'resolved-case', situation: 'resolved', artifact: term.artifact,
    run: fixtures.get('resolved'), recordedAt: stamp });
  const { tape } = decodeEvidence(encodeEvidence(body), 'resolved-case');
  const report = attributionReport(body, tape);
  assert.equal(report.ledgerState, 'all-attributed');
  assert.equal(report.sightings[0].ownerVisit, 42);
  const pending = report.visits.find((entry) => entry.visit === 41);
  assert.ok(pending.pendingReasons.some(({ code }) => code === 'sighting-attributed-elsewhere'));
  const single = attributionReport(body, tape, 42);
  assert.equal(single.visits[0].result, 'confirmed');
  assert.equal(single.selectedVisitFound, true);
});

test('shared terminal: two same-tick independent sightings are separate confirmations, not a duplicate', () => {
  const twin = auditTape(fixtures.get('twin').tape);
  assert.equal(twin.attribution.sightingCount, 2);
  assert.equal(twin.attribution.attributedCount, 2);
  assert.deepEqual(twin.visits.map(({ result }) => result), ['confirmed', 'confirmed']);
  const codes = twin.attribution.sightings.map(({ code }) => code);
  assert.equal(new Set(codes).size, 2);
  assert.deepEqual(twin.attribution.issues, []);
});

test('shared terminal: swapping report arrival order preserves every business verdict', async () => {
  for (const condition of sharedConditions) {
    const normal = auditTape(fixtures.get(condition).tape);
    const swapped = auditTape(swappedFixtures.get(condition).tape);
    assert.deepEqual(swapped.visits.map(({ result }) => result), normal.visits.map(({ result }) => result));
    assert.equal(swapped.attribution.state, normal.attribution.state);
    assert.deepEqual(swapped.attribution.sightings.map((entry) => [entry.code, entry.ownerVisit]),
      normal.attribution.sightings.map((entry) => [entry.code, entry.ownerVisit]));
    const firstArrivalFrame = swapped.visits
      .flatMap((visit) => visit.timeline)
      .find((event) => event.kind === 'arrive').frame;
    assert.ok(firstArrivalFrame > 0);
  }
  await assert.rejects(runTerminal(term, 'routine', { order: 'swapped' }), { code: 'INPUT' });
  await assert.rejects(runTerminal(term, 'resolved', { order: 'sideways' }), { code: 'INPUT' });
});

test('shared terminal situations join the fixture qualification ledger with their own fact patterns', async () => {
  await isolated(async (cabinet) => {
    for (const situation of [...conditions, ...sharedConditions]) {
      await cabinet.put(prepareEvidence({ id: situation, situation, artifact: term.artifact,
        run: fixtures.get(situation), recordedAt: stamp }));
    }
    const result = await qualify(cabinet, 'routine');
    assert.equal(result.result, 'qualified-for-fixture');
    for (const situation of sharedConditions) {
      const slot = result.controls.find((entry) => entry.situation === situation);
      assert.equal(slot.supporting.length, 1);
      assert.equal(slot.contradicted.length, 0);
    }
  });
});
