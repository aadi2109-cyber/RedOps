# Findings the model suggests

A tool-confirmed finding comes from a run the engine recorded. Sometimes the model reads several of them together and
sees something no tool reported (a verbose SQL error on a form that reflects input, say). It may record that as a
**suggestion**, but only with its reasons.

## The reply

```json
{"suggest_finding": {
  "title": "Login form may be injectable",
  "severity": "medium",
  "reason": "The form reflects a database error when a quote is sent",
  "evidence": ["33333333", "22222222"]}}
```

- `evidence` is 1 to 5 ids of findings **a tool produced in this engagement**. Each line of KNOWN FACTS ends with its
  id (`... #33333333`; a collapsed line shows its newest finding's id), the same 8 characters the report prints in
  `[...]`. A model suggestion cannot be cited, so claims do not stack on claims.
- `reason` says why it is valid (15 to 600 characters); `title` is at most 120.
- `severity` may not be higher than the highest finding it cites. To claim more, cite the finding that supports it.
- At most 5 per objective and 20 per engagement; the same title on the same evidence is recorded once.
- It does not end the objective, and it is not a tool run: it does not count toward run ceilings.

A reply that fails a check is not recorded; the model is told which check, and three bad replies in a row end the
objective like any other bad reply.

## What is stored

The suggestion is written to the findings list, mixed in with the others and flagged:

- `type: model_suggestion`, `confidence_source: llm`, `state: observed`, and `evidence.model_suggested`,
  `evidence.needs_confirmation`, `evidence.cited` (full ids) and `evidence.cited_evidence` (each cited finding's
  evidence hash). `parent_finding_id` is the first cited finding and `llm_reasoning` is the reason.
- It has no producing tool, so the lifecycle's corroboration rule cannot count it and nothing ever promotes it. A
  workflow condition such as `any(type='vulnerability')` does not see it either; ask for `type='model_suggestion'`.
- The audit ledger records `finding_suggested` (id, severity, cited ids) and `finding_suggestion_rejected` (the reason).

In `report.md` it is listed with the other findings, after those a tool reported, marked **Suggested by the model, not
confirmed**, with the findings it cites (and their evidence hashes). The summary counts it apart ("2 suggested by
the model, not confirmed"), and `findings.json` has `model_suggested: true`, `confirmed: false` and `cited`.

## Turning it off

`REDOPS_MODEL_FINDINGS_ENABLED=false` (setting `model_findings_enabled`) removes the option from the prompt, stops
showing ids in the context, and refuses the reply. It is on by default because every suggestion carries its evidence
and is flagged; it never changes what a tool confirmed.
