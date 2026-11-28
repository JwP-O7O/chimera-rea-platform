# Chimera × REA Platform (monorepo)

Private monorepo voor de Chimera-verificatieharness, de REA-agentstack en het
DAG-workboard dat alles stuurt richting REA-STUDIO-MVP.

## Inhoud

| Pad | Wat |
|---|---|
| `packages/chimera-core/hermes-plugin/` | Chimera Hermes-plugin: `chimera_verify`, `chimera_rea_inspect`, `chimera_read_evidence`, `chimera_route`, `chimera_workboard` + pre/post-hooks |
| `packages/workboard-dag/` | `dag_workboard_engine.py` + `workboard_schema.json` — deterministische taakstaat met dependency-checks en historie |
| `packages/agents-souls/` | Bestaande agent-rollen (CISO, Blue/Red Team, GRC, Compliance, REA Analyst, Board Chairman) |
| `config/roles/` | De vier MVP-rollen: architect, builder, qa_reviewer, growth (`*.soul.md`) |
| `packages/agent-skills/` | Cyberagency-skillmodules + registry (tshark/PCAP, Metasploit-inspectie, OSINT, Termux-bridge) |
| `packages/rea-mcp/` | MCP-laag rond de REA-toolkit (scaffold, komt in NODE-1+/2) |
| `packages/memory-skills/` | Duurzame skill/knowledge-laag (scaffold) |
| `apps/rea-studio/` | Het MVP-product zelf (start na NODE-1-AUDIT) |
| `.workboard/rea-studio-mvp/` | Lokale DAG-boardstate (runtime; state-bestanden staan in .gitignore) |

## Operationele loop

`agents.md` regelt de globale disciplaine (anti-build-trap, maker-checker,
context-isolatie, PLAN→EXECUTE→DEBUG→TEST→VERIFY). Elk nieuw board-item wordt
aangemaakt via:

```
python3 packages/workboard-dag/dag_workboard_engine.py --dir .workboard/rea-studio-mvp add ...
```

Board-kickoff: epic `REA-STUDIO-MVP`, Nodes 1–4 (audit → deploy/export-tests → auth+billing).

## Herkomst

Samengebundeld uit `/root/empire/hae_command_center` (engine, souls, skills),
`/root/.hermes/plugins/chimera` (Chimera-plugin) en de ideeën in
`docs/ROADMAP_REA_STUDIO_MVP.md`. Runtime-state, logs en PII uit de bron-
directory zijn bewust níét meegenomen.

Licentie: zie `LICENSE` (proprietary).
