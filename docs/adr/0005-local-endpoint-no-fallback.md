# ADR 0005: Local models through the OpenAI-compatible endpoint, with no fallback

- Status: accepted
- Date: 2026-12-10

## Context

The planner has to be a real model with native tool calling, run on a laptop, at no per-token cost,
and nothing may leave the machine. Ollama serves local models through an OpenAI-compatible
`/v1/chat/completions` endpoint with tool calls. The same server also lists cloud-hosted models
(tags ending in `:cloud`) that would send prompts off the machine.

## Decision

- The client speaks the OpenAI-compatible chat API, so the same code can point at any compatible
  server later. The transport refuses any host other than 127.0.0.1, localhost or ::1.
- Model tags ending in `:cloud` (or with `-cloud` in the tag) are refused before any request.
- Every reply's `model` field must match the requested model; otherwise the episode ends with
  `aborted_model_mismatch`.
- Headline model: `qwen2.5:14b` (Apache 2.0, per the license text in the model package). Secondary
  row: `qwen2.5:3b`, which ships under the Qwen Research License (non-commercial use only); it is used
  here for research evaluation (`results/models/licenses.txt`).
- No fallback of any kind: a failed call is retried once if it is a server or connection error, then
  the episode ends with a recorded terminal state. An unreachable server stops the run, which resumes
  with the same command.

## Why

- A silent fallback (another model, a default action, a cached answer for a different request) would
  make the numbers describe something other than what the table says.
- Checking the answering model catches a server that has swapped or aliased the model.

## Consequences

- Throughput is what one laptop gives: about 3 s per step for the 14B model, one request at a time
  (`docs/SIZING.md`). The full run is sized to fit one night.
- Results describe these two quantized models (Q4_K_M) on this server version. Other models need
  their own runs.
