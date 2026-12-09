import { demand } from '../lib/contract.js';
import { checkAuthority, collectAuthority, problem, reference } from './authority.js';
import {
  attributionForVisit,
  buildAttribution,
  sightingIssuesForVisit,
  summarizeAttribution,
} from './attribution.js';

export const POLICY = 'visit-witness/1';
const MIN_CONTACT = 60;
const MAX_VERIFY_DELAY = 150;
const outside = 'outside-authority';
const review = 'needs-evidence';
const arrived = 'confirmed';
const allowedKinds = new Set(['arrive', 'verify', 'depart']);

function sortEvents(a, b) {
  return a.tick - b.tick || a.actor.localeCompare(b.actor, 'en') || a.sequence - b.sequence;
}

function fields(group, kind, concerns) {
  const events = group.filter((event) => event.kind === kind);
  if (events.length !== 1) {
    problem(concerns, events.length === 0 ? 'no-' + kind : 'multiple-' + kind, 'unresolved', events);
    return undefined;
  }
  return events[0];
}

function sequenceCheck({ arrival, confirmation, departure }, issues) {
  if (arrival && departure) {
    if (arrival.sequence >= departure.sequence || departure.tick - arrival.tick < MIN_CONTACT) {
      problem(issues, 'contact-too-short-or-inverted', 'unresolved', [arrival, departure]);
    }
  }
  if (arrival && confirmation) {
    if (confirmation.tick <= arrival.tick || confirmation.tick - arrival.tick > MAX_VERIFY_DELAY) {
      problem(issues, 'confirmation-outside-contact-window', 'unresolved', [arrival, confirmation]);
    }
    if (confirmation.ticket !== arrival.ticket) {
      problem(issues, 'different-confirmation-ticket', 'unresolved', [arrival, confirmation]);
    }
  }
  if (confirmation && departure &&
      (confirmation.tick >= departure.tick || confirmation.ticket !== departure.ticket)) {
    problem(issues, 'departure-does-not-close-confirmation', 'unresolved', [confirmation, departure]);
  }
}

function reconstruct(visit, events, context) {
  const authorityIssues = [];
  const sightingIssues = [];
  const visitEvents = events.filter((event) => allowedKinds.has(event.kind));
  const evidence = {
    arrival: fields(visitEvents, 'arrive', sightingIssues),
    confirmation: fields(visitEvents, 'verify', sightingIssues),
    departure: fields(visitEvents, 'depart', sightingIssues),
  };
  const window = collectAuthority(events, authorityIssues);
  sequenceCheck(evidence, sightingIssues);

  const scopeIssues = [];
  checkAuthority(window, Object.values(evidence), scopeIssues);

  const attribution = context
    ? attributionForVisit(visit, { ...context, windowsById: context.windowsById }, sightingIssues)
    : null;
  if (context) sightingIssuesForVisit(visit, context, sightingIssues);
  // An attributed shared sighting is this visit's own witness; the missing
  // direct verify frame must not block confirmation once ownership is proven.
  if (attribution?.state === 'attributed' && evidence.confirmation === undefined) {
    const index = sightingIssues.findIndex(({ code }) => code === 'no-verify');
    if (index >= 0) sightingIssues.splice(index, 1);
  }

  const issues = [...authorityIssues, ...scopeIssues, ...sightingIssues];
  const outOfScope = scopeIssues.some(({ severity }) => severity === 'outside') ||
    sightingIssues.some(({ severity }) => severity === 'outside');
  const result = outOfScope ? outside : issues.length ? review : arrived;
  const elapsed = evidence.arrival && evidence.departure ? evidence.departure.tick - evidence.arrival.tick : null;

  const sharedSightings = context
    ? context.events.filter((event) => event.kind === 'sight' &&
      attribution.candidateSightings.some((candidate) => candidate.code === event.detail))
    : [];
  const timelineEvents = [...events, ...sharedSightings];
  return {
    visit,
    result,
    window,
    elapsed,
    witnesses: Object.fromEntries(Object.entries(evidence).map(([label, event]) => [label, reference(event)])),
    ...(attribution ? { attribution } : {}),
    issues,
    timeline: [...timelineEvents].sort(sortEvents).map(({ kind, actor, frame, sequence, tick, ticket, detail }) =>
      ({ kind, actor, frame, sequence, tick, ticket, detail })),
  };
}

function group(records) {
  const visits = new Map();
  for (const event of records) {
    if (event.visit === 0) continue;
    demand(event.visit > 0, 'REVIEW', 'Evidence with an invalid visit identity');
    if (!visits.has(event.visit)) visits.set(event.visit, []);
    visits.get(event.visit).push(event);
  }
  return [...visits.entries()].sort(([a], [b]) => a - b);
}

export function auditTape(tape) {
  const allEvents = tape.records;
  const usesSharedTerminal = allEvents.some(({ kind }) => kind === 'sight' || kind === 'bind');
  let context = null;
  let attributionSummary = null;
  if (usesSharedTerminal) {
    const provisionalWindows = new Map();
    for (const [visit, visitEvents] of group(allEvents)) {
      const localIssues = [];
      const window = collectAuthority(visitEvents, localIssues);
      if (window) provisionalWindows.set(visit, window);
    }
    const built = buildAttribution(allEvents, provisionalWindows);
    context = { events: allEvents, windowsById: provisionalWindows, ...built };
    attributionSummary = summarizeAttribution(built.ledger);
  }

  const visits = group(allEvents).map(([visit, visitEvents]) => reconstruct(visit, visitEvents, context));
  const counts = { confirmed: 0, outsideAuthority: 0, needsEvidence: 0 };
  for (const { result } of visits) {
    if (result === arrived) counts.confirmed++;
    else if (result === outside) counts.outsideAuthority++;
    else counts.needsEvidence++;
  }
  const outcome = {
    policy: POLICY,
    status: counts.outsideAuthority > 0 ? outside : counts.needsEvidence > 0 ? review : arrived,
    counts,
    visits,
    stream: {
      physicalFrames: tape.physicalFrames,
      distinctRecords: tape.records.length + 1,
      duplicates: tape.duplicates,
      terminalEnd: reference(tape.end),
    },
  };
  if (attributionSummary) outcome.attribution = attributionSummary;
  return outcome;
}

export function projectVisit(visit) {
  return {
    visit: visit.visit,
    result: visit.result,
    window: visit.window && {
      ticket: visit.window.ticket,
      opensAt: visit.window.opening.tick,
      grantedAt: visit.window.start,
      effectiveUntil: visit.window.deadline,
      scheduledUntil: visit.window.plannedDeadline,
      closedAt: visit.window.closing.tick,
      revokedAt: visit.window.revoked?.tick ?? null,
    },
    elapsed: visit.elapsed,
    observed: Object.fromEntries(Object.entries(visit.witnesses).map(([label, evidence]) =>
      [label, evidence?.tick ?? null])),
    ...(visit.attribution ? {
      attribution: {
        state: visit.attribution.state,
        contested: visit.attribution.contested,
        ownedSighting: visit.attribution.ownedSighting,
        candidateSightings: visit.attribution.candidateSightings,
      },
    } : {}),
    issues: visit.issues.map(({ code, severity }) => ({ code, severity })),
  };
}
