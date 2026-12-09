import { demand } from '../lib/contract.js';
import { problem, reference } from './authority.js';

const MAX_VERIFY_DELAY = 150;
const MIN_CONTACT = 60;

function withinContactWindow(sighting, arrival, departure) {
  if (!arrival || !departure) return false;
  return sighting.tick > arrival.tick && sighting.tick < departure.tick &&
    sighting.tick - arrival.tick <= MAX_VERIFY_DELAY &&
    departure.tick - arrival.tick >= MIN_CONTACT;
}

function bindInAuthority(bind, window) {
  if (!window || bind.ticket !== window.ticket) return false;
  return bind.tick >= window.start && bind.tick < window.deadline;
}

/*
 * Shared duty terminals emit anonymous sightings (visit/ticket zero, a
 * rendezvous code in detail). A later bind ties one code to one visit.
 * The same physical sighting must never confirm two visits, and arrival
 * order alone can never decide ownership.
 */
export function buildAttribution(events, windowsById) {
  const sights = events.filter(({ kind }) => kind === 'sight');
  const bindings = events.filter(({ kind }) => kind === 'bind');
  const byCode = new Map();

  for (const sighting of sights) {
    demand(sighting.visit === 0 && sighting.ticket === 0, 'REVIEW',
      'Shared terminal sighting must stay anonymous until identified');
    const entry = byCode.get(sighting.detail) ?? [];
    if (!byCode.has(sighting.detail)) byCode.set(sighting.detail, entry);
    entry.push(sighting);
  }

  const ledger = {
    sightings: sights.map((event) => ({
      code: event.detail,
      frame: event.frame,
      tick: event.tick,
      actor: event.actor,
      sequence: event.sequence,
      candidates: [],
      binding: null,
      ownerVisit: null,
      state: 'unattributed',
    })),
    bindings: bindings.map((event) => ({
      code: event.detail,
      frame: event.frame,
      tick: event.tick,
      actor: event.actor,
      sequence: event.sequence,
      visit: event.visit,
      ticket: event.ticket,
    })),
    issues: [],
  };
  for (const [, group] of byCode) {
    if (group.length > 1) problem(ledger.issues, 'duplicate-sighting-code', 'unresolved', group);
  }
  const sightingIndex = new Map(ledger.sightings.map((entry) => [entry.code, entry]));
  const claimed = new Map();

  for (const bind of bindings) {
    const sighting = sightingIndex.get(bind.detail);
    if (!sighting) {
      problem(ledger.issues, 'binding-without-sighting', 'unresolved', [bind]);
      continue;
    }
    if (sighting.binding) {
      problem(ledger.issues, 'sighting-bound-twice', 'unresolved', [sighting.binding, bind]);
      continue;
    }
    if (bind.tick < sighting.tick) {
      problem(ledger.issues, 'binding-before-sighting', 'unresolved', [sighting, bind]);
      continue;
    }
    const window = windowsById.get(bind.visit);
    if (!bindInAuthority(bind, window)) {
      problem(ledger.issues, 'binding-outside-authority', 'outside', [bind]);
      continue;
    }
    sighting.binding = reference(bind);
    sighting.ownerVisit = bind.visit;
    sighting.state = 'attributed';
    claimed.set(bind.visit, sighting);
  }

  for (const sighting of ledger.sightings) {
    for (const [visit, window] of windowsById) {
      const arrival = events.find((event) => event.kind === 'arrive' && event.visit === visit);
      const departure = events.find((event) => event.kind === 'depart' && event.visit === visit);
      const fits = withinContactWindow(sighting, arrival, departure);
      if (fits) sighting.candidates.push({ visit, ticket: window?.ticket ?? null });
    }
  }

  const contested = new Set();
  for (const sighting of ledger.sightings) {
    if (sighting.candidates.length > 1 && sighting.state === 'unattributed') {
      for (const { visit } of sighting.candidates) contested.add(visit);
    }
  }

  return { ledger, claimed, contested };
}

export function attributionForVisit(visit, context) {
  const { events, ledger, claimed, contested } = context;
  const arrival = events.find((event) => event.kind === 'arrive' && event.visit === visit);
  const departure = events.find((event) => event.kind === 'depart' && event.visit === visit);
  const ownBindings = ledger.bindings.filter((bind) => bind.visit === visit);
  const candidateSightings = ledger.sightings.filter((sighting) =>
    sighting.candidates.some((candidate) => candidate.visit === visit));
  const owned = claimed.get(visit) ?? null;

  const detail = {
    state: 'independent',
    ownedSighting: owned ? reference(ledger.sightings.find((entry) => entry.code === owned.code)) : null,
    candidateSightings: candidateSightings.map(({ code, frame, tick, state }) => ({ code, frame, tick, state })),
    bindings: ownBindings.map(reference),
    contested: contested.has(visit),
  };

  if (owned) {
    const sightEvent = events.find((event) => event.kind === 'sight' && event.detail === owned.code);
    if (!withinContactWindow(sightEvent, arrival, departure)) {
      detail.state = 'binding-mismatch';
    } else {
      detail.state = 'attributed';
    }
  } else if (candidateSightings.length > 0) {
    detail.state = contested.has(visit) ? 'contested' : 'unmatched-sighting';
  }
  return detail;
}

export function sightingIssuesForVisit(visit, context, issues) {
  const { events, ledger, claimed, contested } = context;
  const arrival = events.find((event) => event.kind === 'arrive' && event.visit === visit);
  const departure = events.find((event) => event.kind === 'depart' && event.visit === visit);
  const window = context.windowsById.get(visit);
  const candidateSightings = ledger.sightings.filter((sighting) =>
    sighting.candidates.some((candidate) => candidate.visit === visit));
  const owned = claimed.get(visit) ?? null;

  if (candidateSightings.length === 0) return;
  for (const sighting of candidateSightings) {
    const sightEvent = events.find((event) => event.kind === 'sight' && event.detail === sighting.code);
    const inWindow = withinContactWindow(sightEvent, arrival, departure);
    if (!inWindow) {
      problem(issues, 'sighting-outside-contact-window', 'unresolved', [sightEvent, arrival, departure].filter(Boolean));
      continue;
    }
    if (sighting.ownerVisit === visit) continue;
    // Once this visit owns its own sighting, other independent sightings are
    // not its concern (the twin case).
    if (owned) continue;
    if (sighting.ownerVisit !== null) {
      problem(issues, 'sighting-attributed-elsewhere', 'unresolved', [sightEvent]);
    } else if (contested.has(visit)) {
      problem(issues, 'unattributed-shared-sighting', 'unresolved', [sightEvent]);
    }
  }

  const ownBindings = ledger.bindings.filter((bind) => bind.visit === visit);
  for (const bind of ownBindings) {
    const sighting = ledger.sightings.find((entry) => entry.code === bind.code);
    const ledgerIssue = ledger.issues.find((entry) =>
      entry.evidence.some((ref) => ref?.frame === bind.frame));
    if (ledgerIssue?.severity === 'outside') {
      problem(issues, ledgerIssue.code, 'outside', [bind]);
      continue;
    }
    if (!sighting) continue;
    const sightEvent = events.find((event) => event.kind === 'sight' && event.detail === bind.code);
    if (sighting.ownerVisit !== visit) continue;
    if (!withinContactWindow(sightEvent, arrival, departure)) {
      problem(issues, 'binding-does-not-match-contact', 'unresolved', [bind, sightEvent]);
    }
    if (window && (bind.ticket !== window.ticket)) {
      problem(issues, 'wrong-ticket-bind', 'outside', [bind]);
    }
  }
}

export function summarizeAttribution(ledger) {
  const states = ledger.sightings.map(({ state }) => state);
  let state;
  if (ledger.issues.some(({ severity }) => severity === 'outside')) state = 'outside-authority';
  else if (states.length === 0) state = 'not-applicable';
  else if (states.every((value) => value === 'attributed')) {
    const distinctOwners = new Set(ledger.sightings.map((entry) => entry.ownerVisit));
    state = distinctOwners.size === ledger.sightings.length ? 'all-attributed' : 'contested';
  } else state = 'contested';
  return {
    state,
    sightingCount: ledger.sightings.length,
    attributedCount: ledger.sightings.filter(({ state: value }) => value === 'attributed').length,
    sightings: ledger.sightings.map(({ code, frame, tick, candidates, binding, ownerVisit, state: value }) =>
      ({ code, frame, tick, candidates, binding, ownerVisit, state: value })),
    bindings: ledger.bindings,
    issues: ledger.issues,
  };
}
