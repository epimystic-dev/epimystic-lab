# epimystic-lab

A continuously-updated workbench of small, useful, **governed** open-source contributions - and a daily research radar of the AI / ML / software frontier.

> Part of [Epimystic](https://epimystic.com) - a codex of the knowable and the unknowable.
> One of a family of labs: [`epimystic-lab`](https://github.com/epimystic-dev/epimystic-lab) / [`governance-lab`](https://github.com/epimystic-dev/governance-lab) / [`defense-lab`](https://github.com/epimystic-dev/defense-lab) / [`repro-lab`](https://github.com/epimystic-dev/repro-lab) / [`agent-guard-lab`](https://github.com/epimystic-dev/agent-guard-lab) / [`ai-ethics-lab`](https://github.com/epimystic-dev/ai-ethics-lab) / [`convergent-disciplines-lab`](https://github.com/epimystic-dev/convergent-disciplines-lab).

## What this is

Each weekday-ish, a governed human-machine process scans the frontier (arXiv, Hacker News, trending repositories, daily papers), and - *when something is genuinely worth building* - produces one small, self-contained, tested artifact here: a focused tool, a clean-room reference implementation of one tractable result, a benchmark or evaluation harness. When nothing clears the bar, it ships **nothing but the radar entry** - restraint is the quality gate, not a failure.

Two things live here:

- **`projects/`** - dated, self-contained micro-projects. Each is independently licensed, tested, and documented; none is a flagship (deep work graduates to its own repository).
- **`research-radar/`** - a dated, curated digest of frontier signal: a few items each cycle with a one-line "why this matters," cited to source.

## The tools currently published

Small, offline, zero-dependency (stdlib-only) hygiene utilities. Each folder has its own README, tests, and LICENSE; click through for install and usage.

| Tool | What it does | Layer |
|---|---|---|
| [`jsonlcheck`](projects/2026-06-29_jsonlcheck/) | Strict streaming JSONL validator with `line:column` diagnostics | Data streams |
| [`jsonldiff`](projects/2026-07-05_jsonldiff/) | Semantic per-path diff for two JSONL streams | Data streams |
| [`jsonlsample`](projects/2026-07-12_jsonlsample/) | Deterministic reservoir / Bernoulli / stratified JSONL sampling | Data streams |
| [`envcheck`](projects/2026-07-05_envcheck/) | dotenv drift, syntax, and credential-pattern checker | Env & secrets |
| [`jwtcheck`](projects/2026-07-12_jwtcheck/) | JWT / auth-secret hygiene linter for `.env` files | Env & secrets |
| [`reqcheck`](projects/2026-07-19_reqcheck/) | Offline supply-chain linter for pip `requirements.txt` | Install manifests |
| [`licensechain`](projects/2026-07-26_licensechain/) | Offline license-chain linter for `dataset -> model -> app` supply | Install manifests |
| [`aicontribcheck`](projects/2026-08-02_aicontribcheck/) | Offline AI-contribution-policy detector for a repo checkout | Repo policy |
| [`skillcheck`](projects/2026-08-09_skillcheck/) | Offline safety linter for agent skill files (SKILL.md / AGENTS.md / skills/ / *.skill.md) | Agent skills |
| [`agentmdlint`](projects/2026-08-16_agentmdlint/) | Maintainability linter for agent instruction files (bloat, duplicates, drift markers) | Agent skills |
| [`oraclecheck`](projects/2026-08-23_oraclecheck/) | AST linter for Python tests: finds oracles anchored to the code under test | Test quality |
| [`elevatescan`](projects/2026-08-31_elevatescan/) | Static scanner for instruction-privilege-escalation shapes in agent-consumed content | Agent-consumed content |
| [`delegcheck`](projects/2026-09-06_delegcheck/) | Static linter for agent-delegation config files (MCP-style descriptors, agent manifests, tool registries) | Agent-delegation config |
| [`mcpservercheck`](projects/2026-09-13_mcpservercheck/) | Static linter for MCP-server registration config files (`.mcp.json`, `mcp.json`, `mcpServers` / `servers` blocks) | MCP-server registration |
| [`sarifcheck`](projects/2026-09-18_sarifcheck/) | Static linter for SARIF 2.1.0 result files (ingest ceilings, absolute host paths, unresolvable rule refs) | Security-scan output |
| [`nbshape`](projects/2026-09-18_nbshape/) | Reproducibility and disclosure linter for notebook JSON (execution order, retained outputs, committed secrets) | Notebooks |
| [`pjhookcheck`](projects/2026-09-20_pjhookcheck/) | Static linter for `package.json` lifecycle-hook and install-time supply-chain shapes (fetch-and-exec hooks, url deps, unpinned versions) | Install-time hooks |
| [`approvchainlint`](projects/2026-09-27_approvchainlint/) | Static linter for agent-tool approval config files (coding-agent permissions, MCP `mcp.json`, generic agent-tool descriptors) - flags approval-laundering shapes (transitive effects beyond the approved invocation) | Agent-tool approvals |
| [`mcptoolcheck`](projects/2026-10-04_mcptoolcheck/) | Static linter for MCP tool-descriptor files (`tools/list` snapshots, server-side manifests, generic tool-advertise JSON) - flags twelve shape defects enabling approval-view fidelity gaps (invisible TAG / bidi / zero-width / PUA bytes) and silent descriptor drift (missing version-hash pin, annotation-flip inconsistency, permissive inputSchema) | MCP tool descriptors |
| [`agentmemcheck`](projects/2026-10-11_agentmemcheck/) | Static linter for agent memory-store files (JSON / JSONL memory records, long-term memory snapshots) - flags twelve shape defects enabling the memory-poisoning attack family named ASI06 in OWASP's 2026 Top 10 for Agentic Applications | Agent memory stores |
| [`devcontainercheck`](projects/2026-10-18_devcontainercheck/) | Static linter for devcontainer.json files - flags twelve shape defects enabling supply-chain, lifecycle-command, and host-escape attacks against VS Code / GitHub Codespaces / Dev Containers CLI consumers | Dev-container config |
| [`renovatelint`](projects/2026-10-26_renovatelint/) | Static linter for Renovate bot config files (renovate.json / .renovaterc.json / renovate key in package.json) - flags twelve shape defects enabling supply-chain, unguarded-automerge, and credential-leak attacks against Renovate-managed dependency updates | Dependency-bot config |
| [`replacecheck`](projects/2026-12-23_replacecheck/) | Offline check whether an old name (function, module, dependency, config key, service) has really been replaced by a new one: separate evidence for each side, five possible answers, and a record that fails CI when a claim of done is not true | Code changes |
| [`seedline`](projects/2026-06-29_seedline/) | One `seed_all(n)` that seeds Python / NumPy / PyTorch RNGs | Reproducibility (lib) |

## How it is made (and what that means)

Every artifact here is produced by **a human-machine hybrid intelligence, rooted in ethics and philosophy**, and passes - *before* it is published - an external, deterministic policy gate and an independent maker-checker review:

- a **de-brand / secret gate** (no vendor lock, no leaked credentials),
- a **clean-room rule** (a paper's *method* is read; never the authors' reference code),
- **tests green**, and
- a **claims-substantiation pass** (a number or a "novel" claim is reproduced-with-evidence or removed).

The gate runs *outside* the builder - the builder proposes, a deterministic harness disposes. A passing gate means **"origin-valid, content-unverified," never "verified-safe."** This discipline is itself the point: it is a working instance of the governance architecture published as [`indras-net`](https://github.com/epimystic-dev/indras-net).

## Honest scope

This is a **research-and-utility lab**, not a product. Artifacts are small by design; reimplementations of published work are *independent implementations*, cited and **not affiliated with or endorsed by the original authors**. Use accordingly, and read each project's own README and LICENSE.

## License

Each `projects/` artifact carries its own LICENSE (permissive by default). The radar and this index are Apache-2.0 unless noted.

---

*Produced by Epimystic, a human-machine hybrid intelligence, under maker-checker.*
