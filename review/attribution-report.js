import { int, demand } from '../lib/contract.js';

function ref(event) {
  return event === null || event === undefined ? null : {
    frame: event.frame,
    actor: event.actor,
    sequence: event.sequence,
    tick: event.tick,
  };
}

/*
 * Rebuilds the shared-terminal attribution story from the archived raw tape:
 * each anonymous sighting, its candidate visits, any later binding, and the
 * resulting per-visit state. Used to trace needs-evidence -> attributed.
 */
export function attributionReport(body, tape, visit) {
  if (visit !== undefined) int(visit, 1, 0xffffffff, 'visit number');
  const outcome = body.review;
  demand(outcome.attribution, 'REVIEW', 'Evidence contains no shared terminal sightings');

  const visits = outcome.visits
    .filter((entry) => visit === undefined || entry.visit === visit)
    .map((entry) => ({
      visit: entry.visit,
      result: entry.result,
      authority: entry.window === null ? null : {
        ticket: entry.window.ticket,
        grantedAt: entry.window.start,
        effectiveUntil: entry.window.deadline,
      },
      observed: {
        arrival: entry.witnesses.arrival,
        departure: entry.witnesses.departure,
        directVerify: entry.witnesses.confirmation,
      },
      attribution: entry.attribution ?? null,
      pendingReasons: entry.issues
        .filter(({ severity }) => severity === 'unresolved')
        .map(({ code, evidence }) => ({ code, evidence })),
    }));

  const sightings = outcome.attribution.sightings
    .filter((sighting) => visit === undefined ||
      sighting.candidates.some((candidate) => candidate.visit === visit) ||
      sighting.ownerVisit === visit)
    .map((sighting) => ({
      code: sighting.code,
      occurred: { tick: sighting.tick, frame: sighting.frame },
      state: sighting.state,
      candidates: sighting.candidates,
      binding: sighting.binding,
      ownerVisit: sighting.ownerVisit,
    }));

  return {
    id: body.id,
    situation: body.situation,
    order: body.order,
    ledgerState: outcome.attribution.state,
    sightingCount: outcome.attribution.sightingCount,
    attributedCount: outcome.attribution.attributedCount,
    sightings,
    bindings: outcome.attribution.bindings.map(ref),
    ledgerIssues: outcome.attribution.issues,
    visits,
    selectedVisitFound: visit === undefined || visits.length > 0,
  };
}
