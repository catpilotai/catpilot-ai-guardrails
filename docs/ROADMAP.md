# Roadmap

Updated 2026-12-07. This page lists what is shipped, what we are building next, and what is parked until someone asks for it. "Shipped" means merged and tested in CI. Where something has not yet been run on a real host, identity provider or SIEM, the entry says so; [`CHANGELOG.md`](../CHANGELOG.md) has the detail, and the [verification status](DEPLOY_ORG.md#verification-status) table has dates and notes for each host check.

To ask for a parked item, comment on its issue. That is how parked work gets picked up.

## Shipped

| Area | What | Run on a real host? |
|---|---|---|
| Baseline content | `catpilot-security-core` (nine components) and `catpilot-safe-building`, with per-host targets | yes |
| Hooks | Destructive-operation, credential and private-key checks on Claude Code, Codex and GitHub Copilot CLI; they block when they cannot run; commands inside `if`, loops, `{ }`, functions and comments are read (#137) | Claude Code and Codex yes (2026-11-19, including the #137 reader and the single-file layout); Copilot CLI: the company-rules hook yes (2026-11-19), the built-in checks not yet in this build (last seen 2026-11-17/18, before #137 and the single-file layout) |
| Company rules v2 | Schema, validator, `migrate`, topic contacts, and expiring exceptions | n/a (offline tools) |
| Company enforcement | Company-rules hook for `protected_branch`, `deploy_host`, `package_registry` and `cloud_account`, in `monitor`, `ask` or `block`, plus a pull-request check | Claude Code and Codex yes, every kind (2026-11-17, 2026-11-19); Copilot CLI yes for `protected_branch` (2026-11-17/18) and for `deploy_host`, `package_registry` and `cloud_account` (2026-11-19); exceptions yes on all three (2026-11-19); `ask` and the pull-request check not yet |
| Session-start rules | The company rules reach the model at every session start on Claude Code and Codex | yes |
| Windows | The hooks run on Windows, with a PowerShell reader | not yet |
| Install | One command per OS (`deploy/org/install.sh`, `install.ps1`), which proves and records the hooks' Python and, on macOS and Linux, places the hooks as one file with a recorded SHA-256 (#158); `verify` and `uninstall` | macOS yes (2026-11-19, with a user-owned Python accepted through the override); Linux in CI; Windows not yet |
| Reference MCP server | `get_guidance`, `check_plan`, `get_template`, `list_approved`; Claude.ai and ChatGPT connectors | yes (2026-09-28) |
| Server sign-in | Opt-in OIDC mode (`--auth oidc`) for Claude.ai and ChatGPT | Auth0 yes, from Claude.ai and ChatGPT (2026-12-07, [note](../evals/reports/2026.12.07-host-check-oidc-auth0.md)); Entra ID and Okta not yet |
| Gateway export | Company rules as generic JSON (`validate_overlay.py export`) | experimental |
| Evidence | Versioned evidence schema, OCSF and ECS export, an opt-in hash chain, and HTTPS forwarding | not yet against a real SIEM |
| Project policy | [Stability](STABILITY.md), [support](../SUPPORT.md), governance, monthly stable releases; the first is [2026.11.19](https://github.com/catpilotai/catpilot-ai-guardrails/releases/tag/2026.11.19) (#101) | n/a |

## Next

Nothing is scheduled. The last item, the sign-in mode checked against a real identity provider (#94), was verified with Auth0 on 2026-12-07.

## Parked until requested

| Item | Why parked | Issue |
|---|---|---|
| Sign-in mode with Entra ID or Okta, and connectors an administrator adds for the whole organization | Each needs a tenant or workspace to check against; the Auth0 run covers the server and both hosts | n/a |
| Windows company rules in the installer (`-Overlay`), the Windows host check and PowerShell hardening | Waiting for a Windows customer | #156, #141–#143 |
| Admin-settings guides for Lovable, Replit, Bolt and v0 | Each needs an admin account on that tool to check against | #154 |
| Hook hardening: crafted shell spellings the parser misreads | Fixed when a real case shows up | #144–#148, #160 |
| Evidence loaded into a real SIEM | Waiting for a customer's SIEM to test against | n/a |
| Framework bundles (`catpilot-<framework>-security`) and agentic-loop packaging | Content is kept in `frameworks/`; no bundle is promised | n/a |
| `catpilot-security-advanced`, `tools/recommend.py`, HIPAA and GDPR mappings | No current demand | n/a |

## Open decisions

#93, #95, #96, #98, #99 and #102 are labelled `question`.
