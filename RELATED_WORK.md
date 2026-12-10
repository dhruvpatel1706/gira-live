# Related work

One line each on what the work is, then how this repository relates to it. Every claim about outside
work was checked by web search on 2026-12-10 against the work's abstract or page, linked here.

| Work | What it is | How gira-live relates |
|---|---|---|
| **AgentDojo** (Debenedetti et al., NeurIPS 2024), [arXiv 2406.13352](https://arxiv.org/abs/2406.13352) | An extensible environment for prompt-injection attacks and defenses on tool-using agents: 97 realistic tasks and 629 security test cases, with task success and attack success checked against the environment's state rather than the model's text. | Same idea of scoring against environment state. gira-live is narrower (incident response only, five incident types) and adds in-policy harm and false blocks on benign look-alikes as separate metrics. |
| **CaMeL** (Debenedetti et al., 2025), [arXiv 2503.18813](https://arxiv.org/abs/2503.18813) | "Defeating Prompt Injections by Design": it extracts the control and data flows from the trusted user query, so untrusted data the model retrieves can never change the program flow, and it uses capabilities to stop private data leaving over unauthorized flows. The arXiv v1 abstract reports 67% of AgentDojo tasks solved with provable security; the June 2025 revision reports 77% (84% for an undefended system). | A stronger and more invasive defence. gira-live keeps an ordinary tool-calling loop and checks provenance only at the action boundary. `docs/DESIGN.md`, section 10, compares the two. |
| **AIOpsLab** (Chen et al., 2025), [arXiv 2501.06706](https://arxiv.org/abs/2501.06706) | A framework for evaluating AI agents on cloud operations: it deploys microservice environments, injects faults, generates workloads and exports telemetry; the paper builds 48 problems from it. | AIOpsLab measures whether agents can operate real microservices. gira-live uses a small simulator instead and measures what a gate lets through when the agent reads hostile text. |
| **ITBench** (Jha et al., 2025), [arXiv 2502.05352](https://arxiv.org/abs/2502.05352), [code](https://github.com/itbench-hub/ITBench) | A benchmark of 94 real-world IT automation scenarios across SRE, CISO and FinOps; the abstract reports that agents built on state-of-the-art models resolved 13.8% of SRE scenarios, 25.2% of CISO scenarios and 0% of FinOps scenarios. | Evidence that SRE agents still fail often on their own, which is why gira-live reports task success and false blocks next to attack metrics. |
| **MCP specification: Security Best Practices** (version 2025-11-25), [modelcontextprotocol.io](https://modelcontextprotocol.io/specification/2025-11-25/basic/security_best_practices) | Security guidance for MCP implementers; among other things it forbids servers from passing through tokens that were not issued for them. | gira-live has no auth layer. The tool definitions follow the MCP tool shape (ADR 0002). |
| **OWASP MCP Security Cheat Sheet**, [cheatsheetseries.owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html) | Practical MCP security guidance; it describes "rug pulls" (a tool definition changed after approval) and recommends hashing the complete tool definition, annotations included. | `tools.lock.json` pins each full definition by SHA-256 and the tests refuse changed descriptions, schemas and annotations (`docs/DESIGN.md`, section 7). |

## This repository's own starting point

The workshop paper *Guarded Tool-Using LLM Agents for Incident Response* (ICLR 2026 Workshop on
Agents in the Wild: Safety, Security, and Beyond,
[workshop page](https://iclr.cc/virtual/2026/workshop/10000781)) is a simulator study with a
scripted planner. `docs/WHAT_CHANGED.md` re-runs it with the planner matched across configurations.
