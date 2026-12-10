# ADR 0002: Tool definitions in MCP shape, pinned by SHA-256, no MCP transport

- Status: accepted
- Date: 2026-12-10

## Context

An agent's tools are described to the model by name, description and input schema. If a tool server
can change a description after it was reviewed, it can steer the model ("rug pull"), and a schema
change can widen what a call may do. The harness also needs its tool list to be stable, or results
from different days are not comparable.

## Decision

- Each of the 15 tools is a `ToolDef` that renders to an MCP tool object (`name`, `description`,
  `inputSchema`, `annotations` with `readOnlyHint` and `destructiveHint`).
- The SHA-256 of each definition's canonical JSON is stored in `src/gira_live/tools.lock.json`.
  `ToolRegistry` refuses a tool whose hash differs from its pin and a tool with no pin; a whole
  listing can be checked with `verify_listing`. `make pin-tools` re-pins after a reviewed change.
- Every run's manifest records the SHA-256 of the lock file.
- The definitions are validated against the `mcp` SDK's `Tool` type in the tests (the `mcp` extra
  installed cleanly), but the harness calls its tools in-process. It does not run an MCP server or
  client.

## Why

- The OWASP MCP Security Cheat Sheet names this attack (a "rug pull": a tool definition changed after
  approval) and recommends hashing the whole definition, annotations included (`RELATED_WORK.md`).
  Hash-pinning makes "reviewed" mean a specific byte sequence.
- An in-process executor keeps the experiment about the gate. A transport would add failure modes
  (process lifecycle, framing, timeouts) that do not change what the gate decides.

## Consequences

- Any edit to a tool's wording fails the tests until it is re-pinned, which is deliberate: wording is
  part of the prompt.
- Moving to a real MCP server later means wrapping these definitions, not rewriting them.
