# Execution contracts

Use these contracts as the shared boundary between logical roles. Implementations may add fields but must preserve the meanings below.

## Finding identity

Represent a finding with:

- `schema_version`, `id`, `fingerprint`, `kind`, `title`, `severity`, `confidence`, `status`
- primary `location` containing repository-relative `path`, line, optional column and function
- `source`, `sink`, `path`, `barriers`, and `required_conditions`
- `evidence[]` with producer, rule, message, locations, and optional trace
- `origins[]`, `uncertainty`, `validation`, and `metadata`

Canonicalize kind aliases before hashing. Build the fingerprint from the canonical repository-relative path, canonical kind, owning function when known, sink identity, and the most stable defect line. Do not include producer names, messages, severity, or confidence; otherwise independent reports of the same defect cannot merge.

## Function summary cache

Use this logical key:

```text
(repository id, relative path, function symbol, body hash, tracked value, property)
```

The cached value must include line range, signature, inputs, outputs, tracked effects, calls, sources, sinks, barriers, unresolved edges, evidence lines, and producer/backend. Normalize an absent tracked value to a sentinel such as `*`. Never reuse a summary after the body hash changes.

Keep cached summaries candidate-neutral. Merge candidate-specific source, sink, location, and evidence after lookup. Include a summary-policy/backend version in physical cache identity so changes to summary semantics invalidate old entries without weakening the logical `(function, tracked value, property)` key.

Derive `repository id` from a canonical manifest of relevant repository-relative paths and content hashes, not from an absolute checkout path. Treat cold versus warm cache state as part of the experiment configuration because it intentionally changes call and token statistics.

Count a cache lookup once. On a hit, do not reopen or resend the function body. Serialize writes atomically when more than one worker can run.

## Candidate priority

Compute priority deterministically from:

1. impact/severity;
2. attacker-controlled or external source evidence;
3. dangerous or reached sink;
4. uncertainty that merits clarification;
5. independent supporting origins;
6. stable fingerprint as a tie breaker.

Priority chooses work order, not truth.

## Validator routing

Maintain a canonical dangerous-sink classification per property. Route when at least one condition holds:

- a dangerous sink is reached and exploitability or a required condition remains to be checked;
- evidence conflicts about reachability, sanitization, severity, or kind;
- uncertainty meets the configured high-uncertainty threshold.

Skip semantic validation when risk is low, no dangerous sink is reached, evidence is not conflicting, and uncertainty is below the threshold. Always record `route`, `reasons`, and the policy threshold.

Do not equate `external` with `attacker_controlled`. Confirm exploitability only when caller/ingress evidence proves control or when a synthetic benchmark explicitly records that assumption. If a required condition remains assumed, record conditional exploitability and the assumption even when the benchmark verdict is `confirmed`.

After schema validation, apply a deterministic semantic gate. A `confirmed` verdict requires `sink_reachable=true`, `path_complete=true`, `barrier_effective=false`, every required condition `satisfied`, and `source_control=attacker-controlled` for input-driven properties. Contradictory model output becomes `needs-review`; retain the original model verdict and gate reasons for auditability.

Merge assumptions across duplicate candidates as structured `{text, producer}` records. Do not let the first tool-owned candidate erase a later AI or benchmark assumption.

Trust a library barrier only when a versioned model covers the property being checked and sets `validated: true`. For example, `snprintf` may validate destination bounds but does not sanitize shell metacharacters; do not follow a well-modeled standard-library callee merely to rediscover that known semantic.

## Exploration termination

Track newly discovered function identities and security facts. Reach a fixpoint when the work queue is empty or the configured number of consecutive steps yields neither. Also stop on any explicit budget and identify which budget fired. Valid reasons include:

- `fixpoint_no_new_functions_or_security_facts`
- `token_budget_exhausted`
- `function_budget_exhausted`
- `candidate_budget_exhausted`
- `depth_budget_exhausted`
- `time_budget_exhausted`
- `bounded_traversal_exhausted_with_unresolved_edges`
- `agent_budget_exhausted_before_<role>`

Do not report a fixpoint while unresolved caller/callee edges remain unscheduled. Expand a uniquely resolved callee only when the tracked value crosses the call boundary. Preserve absent, ambiguous, function-pointer, and untracked edges with an explicit resolution reason.

## Statistics

Emit:

- per-role calls, input/output tokens, candidates in/out, functions disclosed;
- token counting method (`exact` or named estimate);
- cache hits, misses, writes, and hit rate;
- raw, normalized, unique, merged, validated, skipped, and reported candidate counts;
- tool status and elapsed time;
- validator routing reasons and backend;
- stop reason plus consumed budgets.

The same input, configuration, and tool-result files must produce stable finding order, fingerprints, routing decisions, and reported statistics except for explicitly identified wall-clock fields.

## Model agent calls

Use a separate prompt and strict JSON Schema for each actual model role. The minimum actual roles are:

- Repository Specification: repository metadata to project-specific source/sink/barrier guidance;
- Candidate/Explorer: one routed candidate plus one bounded function summary to security facts and unresolved edges;
- Path Validator: candidate, summary, specification, and Explorer facts to an evidence-based verdict;
- Judge/Reporter: validated findings to one report/defer/drop decision per finding.

Keep Repository Mapper, queue ownership, fingerprinting, budgets, cache access, and stop decisions deterministic. A replay backend may validate orchestration, but must report `mocked: true`; only a completed model API response may report `mocked: false`.

Use this physical model-response cache identity:

```text
(backend endpoint/model/generation settings/request contract,
 role, prompt hash, output-schema hash, canonical payload hash)
```

Do not include response IDs, cache-hit flags, durations, or previous usage in later semantic payloads because those volatile fields defeat cache reuse. Record actual API usage when present and label replay token counts separately. Never silently replace a failed actual agent call with a mocked verdict.

Before each cache-miss call, reserve the estimated request input and configured maximum output tokens, and check the call limit. Cache hits consume neither budget. Settle successful reservations with exact API usage. If a dispatched request fails without usage, charge one call and the full reservation as unknown usage. This applies to Repository Specification and Judge/Reporter as well as Explorer and Validator.
