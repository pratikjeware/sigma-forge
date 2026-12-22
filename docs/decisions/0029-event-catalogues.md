# 0029. Event catalogues: show and check the vendor's real event IDs and names

- Status: Accepted
- Date: 2026-12-22

## Context

Field dictionaries (ADR 0014) stop invented fields, but nothing stopped invented
**events**. In the M4 rules the model used Security event 4720 for a DSRM password change,
and Okta event types such as `user.mfa.factor_deactivated` that Okta does not have. These
rules are valid and can never fire.

## Decision

- `field_dictionaries/events/<name>.yaml` lists the events of the dictionary with the same
  name: the field that carries the event identity, its sources, the events, and whether
  the list is the vendor's **complete** one.
    - Windows Security: the 370 event IDs and the first sentence of each summary from Microsoft's *Appendix L: Events
      to Monitor* (CC BY 4.0). It leaves out events such as 5145, so it is not complete.
    - Okta: all 1,233 event types of Okta's published catalogue. Only the names are
      copied, since they describe the event. It is complete.
- The generation prompt shows the 15 entries closest to the behaviour. The ranking is
  lexical (shared word stems, rare words weigh more): no model call, deterministic, about
  300 tokens.
- An event outside a complete catalogue is an error, `fields.event`, with the closest real
  names. Values outside an incomplete one are not reported.
- The `examples` and `no-rag` ablation variants, which hide the field dictionary, hide the
  events too.

## How the lists were chosen and checked

Both lists are taken whole from the vendor, not picked for the benchmark's techniques. The
ranking was checked on SigmaHQ rules instead of the benchmark tasks: with a rule's title and
description as the query, the top 15 include one of its own events for 82 of 124 Windows
Security rules and 11 of 17 Okta rules. All 24 Okta event types SigmaHQ rules use are in the
catalogue.

## Consequences

- When the ranking misses, the model is told to use an event it is sure of, so a missing
  entry does not forbid the right answer.
- The lists age. Okta adds event types; a new one is rejected until the file is refreshed
  from the source it names.
- CloudTrail has no catalogue: event names are the API actions of every AWS service, and the
  behaviour text usually names the call.
