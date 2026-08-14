---
name: token-efficient-sast
description: Run token-efficient multi-agent SAST over C/C++ repositories using repository maps, progressive function-level code disclosure, shared function/value/property caching, deterministic candidate normalization and deduplication, risk queues, conditional path validation, and measurable stopping rules. Use for repository-scale C/C++ security exploration, SAST result triage, source-to-sink validation, or an MVP/experiment that must avoid repeatedly sending the same code to agents.
---

# Token-Efficient SAST

Apply an execution policy that reduces explored code and agent calls, not merely prompt length. Keep deterministic collection independent from semantic validation.

## Run the workflow

1. **Map before reading code.** Start from paths, symbols, signatures, line ranges, bidirectional call edges, entry points, critical operations, and tool locations. Prefer Clang AST evidence and label regex fallback. Do not give an agent a whole file when a function or bounded snippet is sufficient.
2. **Specify, then collect deterministically.** Let Repository Specification propose bounded exact source/sink/barrier identifiers. Compile only safe literal identifiers into `rg` collection; never create a vulnerability from a pattern match alone. Normalize `rg`, Cppcheck, Semgrep CE, optional Clang Analyzer, and AI-originated candidates into the common finding contract. Treat every producer as candidate evidence, never as ground truth.
3. **Deduplicate before exploration.** Canonicalize kind and path, compute the finding fingerprint, merge producers and evidence, and enqueue only the owner of each fingerprint.
4. **Claim cached work.** Before reading a function, query the shared cache with `(function identity, tracked value, property)`. Include a body hash in the function identity so edits invalidate stale summaries.
5. **Plan semantic batches, then shard execution.** Define a semantic batch as one `(entry point, security property)` whose functions are in both forward reachability from the entry point and reverse reachability from a property-specific critical operation. This is a possible call trace, not dataflow proof. Split oversized batches again by function, LOC, and estimated-token limits. Share function IDs and summaries across overlapping batches; do not copy bodies.
6. **Disclose code progressively.** On a cache miss, expose only the requested function and summarize it with inputs, outputs, tracked-value effects, calls, sources, sinks, barriers, unresolved edges, and evidence lines. Follow a caller or callee only when the tracked value crosses that boundary or an unresolved security fact requires it.
7. **Bound iterative graph queries.** If Explorer uses an action-observation loop, allow only validated graph tools, reject duplicate queries, cap graph turns and newly disclosed functions, and cache every model turn. The Orchestrator executes tools and owns stop decisions; the model never mutates graph or batch state.
8. **Prioritize and route.** Process candidates by severity, input controllability, sink impact, uncertainty, and independent evidence. Invoke a Path Validator only for a reached sink, conflicting evidence, or high uncertainty. Preserve low-risk static evidence without a semantic validation call.
9. **Judge from evidence.** Require locations and a defensible path or explicit unresolved assumptions. Do not decide by tool count or agent majority.
10. **Gate model verdicts deterministically.** A `confirmed` Validator result requires a reachable sink, complete path, no effective barrier, all required conditions satisfied, and attacker control for input-driven properties. Downgrade contradictions to `needs-review` before Judge/Reporter.
11. **Stop deliberately.** End exploration at a fixpoint with no new function or security fact, or at an explicit token, call, function, graph-query, depth, candidate, or time budget. Reserve estimated input plus maximum output before every uncached model call, including Specification and Judge. Record the reason; never silently truncate.

Read [references/contracts.md](references/contracts.md) when implementing or changing schemas, cache keys, routing, statistics, or termination behavior.

## Separate logical roles

- **Orchestrator:** own budgets, fingerprints, queue leases, cache access, routing, and stop decisions.
- **Repository Mapper:** return repository structure and bounded symbol metadata, not security verdicts.
- **Repository Specification:** propose bounded source, sink, barrier, and wrapper semantics for the Full Multi profile.
- **Security Model:** select project-specific wrapper, source, propagator, and sanitizer opportunities for deterministic validation and static-rule compilation.
- **Candidate/Explorer:** form and extend hypotheses using summaries and requested snippets.
- **Path Validator:** test reachability, attacker control, barriers, required conditions, and contradictions for routed candidates only.
- **Judge/Reporter:** consolidate evidence, confidence, assumptions, status, and reproducibility metadata.

Run roles in one process for a small MVP when practical. Split them into agents only for independent, bounded work. Make every agent use the same contracts, fingerprinting, cache, and queue ownership so parallelism does not duplicate code analysis.

When an actual model backend is enabled, invoke Repository Specification, Candidate/Explorer, Path Validator, and Judge/Reporter with separate role prompts and strict JSON schemas. Keep Repository Mapper and orchestration deterministic. Skip both Explorer and Validator model calls for candidates that fail the routing policy.

## Choose Full Multi or Security-Model-first Hybrid

- Use **Full Multi** as the strong cross-check profile: run Repository Specification once, then route every fixed candidate through Candidate Explorer and Path Validator, with Judge/Reporter invoked by policy.
- Use **Security-Model-first Hybrid** as the cost-controlled general profile: build the current baseline and Security Model delta, reselect semantic batches from the combined candidates, close candidates only when deterministic evidence is sufficient, and escalate unresolved high-risk candidates to Candidate Explorer, Path Validator, and conditional Judge/Reporter.
- Do not call the single-agent `--enhance` path Multi-Agent. It stops after Security Model compilation, augmented static scanning, and deterministic delta validation.
- Keep general execution and comparison separate. General Hybrid derives batch and candidate IDs from the current run; a Full Multi versus Hybrid experiment freezes the same batch and candidate IDs for both profiles. Report detailed `status` agreement separately from final `report/drop/defer` disposition agreement.
- Never let Agent agreement override deterministic contradictions. Unresolved evidence remains `needs-review` or `defer` rather than being closed as safe.

## Enforce token accounting

For every logical role, record calls, input tokens, output tokens, candidates received/emitted, and functions disclosed. Record exact model usage when available; otherwise label the deterministic character-based estimate. Also record cache hits/misses, duplicates removed, validator calls/skips, tool runtimes, and the termination reason.

Cache model responses by backend/model, role, prompt hash, schema hash, and canonical payload hash. On a hit, record the avoided call and saved original token usage rather than counting it as a new model call.

Include every response-affecting backend setting in the physical cache identity. Prefer a dated immutable model snapshot for reproducible experiments; invalidate the persistent cache when a mutable alias changes.

## Preserve validation integrity

- Keep deterministic tool collection independent of AI candidate generation.
- Keep `external` and `attacker_controlled` distinct; record synthetic assumptions and conditional exploitability explicitly.
- Keep Path Validator context limited to the candidate, relevant summaries, and bounded evidence snippets.
- Mark deterministic or mocked validators explicitly; never present them as an AI security judgment.
- Retain uncertainty and missing edges instead of inventing a complete source-to-sink path.
- Treat Clang Analyzer as optional independent deep evidence after routing. A warning does not auto-confirm, and no warning does not prove safety.
- Use SQLite leases only for same-host/shared-filesystem work ownership unless result and cache coordination are also made distributed-safe.
- Keep CodeQL outside the required path unless its database build is reproducible in the target environment.
