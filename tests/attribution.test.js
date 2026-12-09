import assert from 'node:assert/strict';
import { test } from 'node:test';
import { crc32 } from '../wire/record.js';
import { readTape } from '../wire/reader.js';
import { auditTape } from '../review/findings.js';
import { compareDelivery } from '../review/lineage.js';

function packet(kind, actor, sequence, visit, ticket, tick, detail = 0) {
  const bytes = Buffer.alloc(32);
  Buffer.from('VLOG').copy(bytes);
  bytes.writeUInt8(1, 4);
  bytes.writeUInt8(kind, 5);
  bytes.writeUInt8(actor, 6);
  for (const [index, value] of [sequence, visit, ticket, tick, detail].entries()) {
    bytes.writeUInt32LE(value, 8 + index * 4);
  }
  bytes.writeUInt32LE(crc32(bytes.subarray(0, 28)), 28);
  return bytes;
}

// kind ids: open=1 grant=2 revoke=3 arrive=4 verify=5 depart=6 close=7 end=8 sight=9 bind=10
const office = 1;
const terminal = 2;
const witness = 3;

function sharedBase() {
  return [
    packet(1, office, 1, 41, 0, 100, 2400),
    packet(2, office, 2, 41, 91, 200, 2000),
    packet(1, office, 3, 42, 0, 210, 2600),
    packet(2, office, 4, 42, 92, 260, 2200),
  ];
}

function endMarker(sequence, frames, count = 2) {
  return packet(8, office, sequence, 0, 0, 2600, count);
}

function audit(frames) {
  return auditTape(readTape(Buffer.concat(frames)));
}

test('one anonymous shared sighting keeps both visits pending and never confirms twice', () => {
  const frames = [
    ...sharedBase(),
    packet(4, terminal, 1, 41, 91, 430, 0),
    packet(4, terminal, 2, 42, 92, 520, 0),
    packet(9, witness, 1, 0, 0, 560, 7001),
    packet(6, terminal, 3, 41, 91, 700, 0),
    packet(6, terminal, 4, 42, 92, 825, 0),
    packet(7, office, 5, 41, 0, 2000, 0),
    packet(7, office, 6, 42, 0, 2200, 0),
    endMarker(7, 12),
  ];
  const outcome = audit(frames);
  assert.equal(outcome.status, 'needs-evidence');
  assert.deepEqual(outcome.visits.map(({ result }) => result), ['needs-evidence', 'needs-evidence']);
  assert.equal(outcome.attribution.state, 'contested');
  const [first, second] = outcome.visits;
  assert.deepEqual(first.attribution.candidateSightings.map(({ code }) => code), [7001]);
  assert.equal(first.attribution.contested, true);
  assert.equal(second.attribution.contested, true);
  for (const visit of outcome.visits) {
    assert.ok(visit.issues.some(({ code }) => code === 'unattributed-shared-sighting'));
    assert.ok(visit.issues.some(({ code }) => code === 'no-verify'));
  }
  const sighting = outcome.attribution.sightings[0];
  assert.deepEqual(sighting.candidates.map(({ visit }) => visit), [41, 42]);
  assert.equal(sighting.state, 'unattributed');
  assert.equal(sighting.binding, null);
});

test('a later binding confirms only the identified visit and preserves the other pending facts', () => {
  const frames = [
    ...sharedBase(),
    packet(4, terminal, 1, 41, 91, 430, 0),
    packet(4, terminal, 2, 42, 92, 520, 0),
    packet(10, terminal, 3, 42, 92, 640, 7001),
    packet(9, witness, 1, 0, 0, 560, 7001),
    packet(6, terminal, 4, 41, 91, 700, 0),
    packet(6, terminal, 5, 42, 92, 825, 0),
    packet(7, office, 5, 41, 0, 2000, 0),
    packet(7, office, 6, 42, 0, 2200, 0),
    endMarker(7, 13),
  ];
  const outcome = audit(frames);
  assert.deepEqual(outcome.visits.map(({ result }) => result), ['needs-evidence', 'confirmed']);
  assert.equal(outcome.attribution.state, 'all-attributed');
  const [first, second] = outcome.visits;
  assert.equal(second.attribution.state, 'attributed');
  assert.equal(second.attribution.ownedSighting.frame, 8);
  assert.deepEqual(second.issues, []);
  assert.equal(first.attribution.state, 'unmatched-sighting');
  assert.ok(first.issues.some(({ code }) => code === 'sighting-attributed-elsewhere'));
  // The first visit's own observations and authority remain independently reviewable.
  assert.equal(first.witnesses.arrival.tick, 430);
  assert.equal(first.window.ticket, 91);
  assert.equal(first.window.deadline, 2000);
});

test('two same-tick independent sightings with distinct codes confirm both visits separately', () => {
  const frames = [
    ...sharedBase(),
    packet(4, terminal, 1, 41, 91, 430, 0),
    packet(4, terminal, 2, 42, 92, 520, 0),
    packet(9, witness, 1, 0, 0, 560, 7001),
    packet(9, witness, 2, 0, 0, 560, 7002),
    packet(10, terminal, 3, 41, 91, 640, 7001),
    packet(10, terminal, 4, 42, 92, 650, 7002),
    packet(6, terminal, 5, 41, 91, 700, 0),
    packet(6, terminal, 6, 42, 92, 825, 0),
    packet(7, office, 5, 41, 0, 2000, 0),
    packet(7, office, 6, 42, 0, 2200, 0),
    endMarker(7, 15),
  ];
  const outcome = audit(frames);
  assert.deepEqual(outcome.visits.map(({ result }) => result), ['confirmed', 'confirmed']);
  assert.equal(outcome.attribution.sightingCount, 2);
  assert.equal(outcome.attribution.attributedCount, 2);
  const owners = outcome.attribution.sightings.map(({ code, ownerVisit }) => [code, ownerVisit]);
  assert.deepEqual(owners, [[7001, 41], [7002, 42]]);
  assert.deepEqual(outcome.attribution.issues, []);
});

test('binding the same sighting twice and binding an unknown code are rejected, not double-confirmed', () => {
  const doubleBind = [
    ...sharedBase(),
    packet(4, terminal, 1, 41, 91, 430, 0),
    packet(4, terminal, 2, 42, 92, 520, 0),
    packet(9, witness, 1, 0, 0, 560, 7001),
    packet(10, terminal, 3, 41, 91, 640, 7001),
    packet(10, terminal, 4, 42, 92, 650, 7001),
    packet(6, terminal, 5, 41, 91, 700, 0),
    packet(6, terminal, 6, 42, 92, 825, 0),
    packet(7, office, 5, 41, 0, 2000, 0),
    packet(7, office, 6, 42, 0, 2200, 0),
    endMarker(7, 14),
  ];
  const outcome = audit(doubleBind);
  assert.ok(outcome.attribution.issues.some(({ code }) => code === 'sighting-bound-twice'));
  assert.equal(outcome.attribution.sightings[0].ownerVisit, 41);
  assert.deepEqual(outcome.visits.map((visit) => visit.result), ['confirmed', 'needs-evidence']);

  const orphan = [
    ...sharedBase(),
    packet(4, terminal, 1, 41, 91, 430, 0),
    packet(4, terminal, 2, 42, 92, 520, 0),
    packet(9, witness, 1, 0, 0, 560, 7001),
    packet(10, terminal, 3, 42, 92, 640, 9999),
    packet(6, terminal, 4, 41, 91, 700, 0),
    packet(6, terminal, 5, 42, 92, 825, 0),
    packet(7, office, 5, 41, 0, 2000, 0),
    packet(7, office, 6, 42, 0, 2200, 0),
    endMarker(7, 14),
  ];
  const orphanOutcome = audit(orphan);
  assert.ok(orphanOutcome.attribution.issues.some(({ code }) => code === 'binding-without-sighting'));
  assert.equal(orphanOutcome.attribution.sightings[0].state, 'unattributed');
  assert.deepEqual(orphanOutcome.visits.map((visit) => visit.result), ['needs-evidence', 'needs-evidence']);
});

test('a binding outside the granted authority cannot confirm and is reported per visit and on the ledger', () => {
  // Visit 42's grant expires at tick 700; the bind at 760 is too late.
  const frames = [
    packet(1, office, 1, 41, 0, 100, 2400),
    packet(2, office, 2, 41, 91, 200, 2000),
    packet(1, office, 3, 42, 0, 210, 2600),
    packet(2, office, 4, 42, 92, 260, 700),
    packet(4, terminal, 1, 41, 91, 430, 0),
    packet(4, terminal, 2, 42, 92, 520, 0),
    packet(9, witness, 1, 0, 0, 560, 7001),
    packet(6, terminal, 3, 41, 91, 600, 0),
    packet(10, terminal, 4, 42, 92, 760, 7001),
    packet(6, terminal, 5, 42, 92, 825, 0),
    packet(7, office, 5, 41, 0, 2000, 0),
    packet(7, office, 6, 42, 0, 2200, 0),
    endMarker(7, 13),
  ];
  const outcome = audit(frames);
  assert.equal(outcome.attribution.state, 'outside-authority');
  assert.ok(outcome.attribution.issues.some(({ code }) => code === 'binding-outside-authority'));
  const second = outcome.visits.find(({ visit }) => visit === 42);
  assert.equal(second.result, 'outside-authority');
  assert.ok(second.issues.some(({ code }) => code === 'binding-outside-authority'));
  assert.equal(outcome.attribution.sightings[0].state, 'unattributed');
});

test('arrival order changes delivery frames but cannot change the attribution verdict', () => {
  const normal = [
    ...sharedBase(),
    packet(4, terminal, 1, 41, 91, 430, 0),
    packet(4, terminal, 2, 42, 92, 520, 0),
    packet(10, terminal, 3, 42, 92, 640, 7001),
    packet(9, witness, 1, 0, 0, 560, 7001),
    packet(6, terminal, 4, 41, 91, 700, 0),
    packet(6, terminal, 5, 42, 92, 825, 0),
    packet(7, office, 5, 41, 0, 2000, 0),
    packet(7, office, 6, 42, 0, 2200, 0),
    endMarker(7, 13),
  ];
  const swapped = [
    ...sharedBase(),
    packet(4, terminal, 1, 42, 92, 520, 0),
    packet(4, terminal, 2, 41, 91, 430, 0),
    packet(6, terminal, 3, 41, 91, 700, 0),
    packet(10, terminal, 4, 42, 92, 640, 7001),
    packet(9, witness, 1, 0, 0, 560, 7001),
    packet(6, terminal, 5, 42, 92, 825, 0),
    packet(7, office, 5, 41, 0, 2000, 0),
    packet(7, office, 6, 42, 0, 2200, 0),
    endMarker(7, 13),
  ];
  const a = audit(normal);
  const b = audit(swapped);
  assert.deepEqual(a.visits.map(({ result }) => result), b.visits.map(({ result }) => result));
  assert.deepEqual(a.attribution.sightings.map(({ ownerVisit }) => ownerVisit),
    b.attribution.sightings.map(({ ownerVisit }) => ownerVisit));
  const delivery = compareDelivery(readTape(Buffer.concat(normal)), readTape(Buffer.concat(swapped)));
  assert.equal(delivery.sourceSequenceMatch, false);
});
