# ADR 0003: Record every model reply and replay runs with the network blocked

- Status: accepted
- Date: 2026-12-10

## Context

Results that depend on a live model are hard to check: the next person has a different machine, a
different server version, or no model at all. Temperature 0 and a fixed seed help, but they do not
promise the same tokens across server versions, hardware or batch conditions.

## Decision

- Every reply, and every HTTP error, is stored in `responses.jsonl.gz`, keyed by the SHA-256 of the
  full request body (model, messages, tools, seed, limits).
- A request whose key is already in the store is answered from the store. This also shares work
  between gates: the three gates send identical requests until their first different decision.
- `gira-live replay` re-runs every recorded episode with no transport and the network blocked.
  Every field must match except a `nondeterministic` section (gate timings, store hits, time spent in
  this invocation), and `RESULTS.md` must rebuild byte for byte. `make reproduce` runs this.
- Episodes are appended to `episodes.jsonl` as they finish; a stopped run resumes with the same
  command.

## Why

- Anyone can check that the published tables follow from the recorded replies, without a GPU.
- Sharing identical requests cut the smoke run's model calls by about half (182 of 351 served from the
  store).
- Recording HTTP errors made one real server failure replayable (`FAILURES.md`, F11); before that
  change, the episode could not be replayed.

## Consequences

- Replay proves the scoring and the gates are deterministic given the replies. It does not prove the
  model would answer the same way again.
- The store holds the full replies, so it grows with the run (the smoke run's store is small; the full
  run's will be larger but still text).
- Changing anything that enters the request (prompt, tool wording, limits) produces new keys and new
  model calls, which is correct.
