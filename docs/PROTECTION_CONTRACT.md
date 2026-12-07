# Protection contract

Status: three advisory skills shipped; four narrowly scoped hooks shipped for Claude Code, Codex and GitHub Copilot CLI, each labeled as enforcement for its own paths only; harness gates shipped that enforce only where a harness calls them; live-host results recorded in the tested-runtimes table in [`REFERENCE.md`](REFERENCE.md#tested-runtimes) and the [verification status](DEPLOY_ORG.md#verification-status) in `DEPLOY_ORG.md`.

## What the repository provides

The public package provides local security instructions for three audiences (coding agents, people building with an AI assistant, and teams building an agent loop), reference material, a deterministic bundler with per-host rendering, an organization-overlay schema and validator, three host hooks, a self-hosted reference MCP server, and offline evaluation tooling. None of it observes an employee's work, authenticates an organization, runs security scans automatically, or installs a mandatory execution gate on every path.

The baseline does not call Catpilot or send telemetry. Installing it does not change the AI host's own data-handling terms or permissions. Do not put confidential company material in this public repository or a public fork; an overlay lives outside the tree, and the bundler refuses to build if one is inside it.

## Three different capabilities

| Mode | What it means | What constitutes evidence |
| --- | --- | --- |
| Advice | An agent consults guidance and recommends a safer approach | The actual response and the relevant policy/source, with limitations |
| Contextual coaching | A supported event produces a brief explanation and one useful next step | The event, response, and observed follow-through; not an implied quiz or completion |
| Enforcement | A particular action cannot proceed without an external, trusted check | Tool/action trace showing the check and denial/allow decision on that path, including failure-mode tests |

All three skills in this repository are advice. The safe-building skill also tells the assistant how to coach, but a coaching *event* (a supported trigger in a work surface) is a Catpilot platform capability, not something a skill file can produce. The only enforcement in this repository is the four hooks in `hooks/`, for Claude Code, Codex and GitHub Copilot CLI ([`hooks/README.md`](../hooks/README.md) lists which host runs which), and the same checks as harness gates, which enforce only inside a harness that calls them: one denies a literal credential in a shell command, one denies a literal credential or private-key block in a file write or edit, one denies a high-blast-radius shell command, including a database or cache wipe, and one applies the company's own enforcement rules (a force push to a branch the company protects; a deploy host, package registry or cloud account it has not approved) by each rule's mode, `block`, `ask` or `monitor`. Two further checks exist only as harness gates: an outbound-URL check (internal, metadata, and non-public addresses) and a file-path check (credential paths and paths outside the allowed directories). Each hook's claim is limited to its tool paths on the host versions in the tested-runtimes table and the verification status. None is an adversarial control: each stops the accidental action an agent proposes, and a deliberately disguised command can pass. None offers a bypass the agent can use itself; false positives are resolved by a person.

A refusal in a conversation is not proof that every action path is blocked. A published skill is not necessarily installed; an installed skill is not necessarily active; an active instruction is not necessarily followed. A correct learner answer is not proof that an application changed. A pasted instruction block in ChatGPT, Copilot, Lovable, Bolt, Replit, or v0 is text the model may or may not weigh; nothing on those hosts blocks anything.

## Status vocabulary

Use the narrowest supported description:

- **Authored:** a rule or test exists.
- **Reviewed:** a named reviewer accepted a particular version and scope.
- **Published:** that version is available for distribution.
- **Installed:** a recorded host has the expected files/version.
- **Activated:** an observable host signal shows the relevant instructions/configuration were made available in that session.
- **Behavior observed:** a recorded scenario produced a particular response or action.
- **Enforced on a named path:** a trusted mechanism prevented an action in a verified test.

Do not replace these states with one green “protected” badge. Report unknown, unavailable, and not tested explicitly.

## Where each claim lives

| Claim | Where it is recorded | What it is based on |
| --- | --- | --- |
| A skill loads on a host | `docs/REFERENCE.md`, tested-runtimes table | A host signal from a recorded session (for Claude Code, the session's own listing of available skills), not the model saying so |
| A hook blocks a Bash command (a literal credential or a destructive operation) or a file write (a literal credential or a private-key block) | `docs/REFERENCE.md`, tested-runtimes table; `evals/reports/` verification notes | A tool-result trace showing the host applied the hook's deny decision, plus a control run without the hook |
| A company enforcement rule blocks a command (a force push to a branch the company protects; a deploy, package registry or cloud account it has not approved) | `docs/DEPLOY_ORG.md`, verification status; `evals/reports/` verification notes | A host-check run: the tool's own denial, the target unchanged, a content-free evidence line naming the rule, and a control run with no hook in which the action ran |
| Company rules reached the model at session start | `docs/DEPLOY_ORG.md`, verification status; `evals/reports/` verification notes | A session answering with distinctive values from installed test rules, and saying so when the rules had expired; on Codex, a `rules_delivered` or `rules_expired` evidence line |
| The safe-building skill changes responses | `evals/reports/<release>.md` when one exists | The with/without runner in `tools/eval.py`, heuristic scores, human review |
| Company values are current | The private bundle's `catpilot.json` (`overlay`) and its `metadata.catpilot-overlay` frontmatter summary | The overlay's `reviewed_on` and `expires_on`, checked at build time |
| A host called the reference MCP server | `docs/REFERENCE.md`, tested-runtimes "Coaching (MCP)" column; `evals/reports/` verification notes | A tool call and its result in the host's own transcript, with the server's `unknown_policy` and `policy_source` fields in the result |
| A host signed in to the reference server and got only its group's rules | `docs/spec/SERVER_AUTH.md`, status; `evals/reports/` verification notes | The identity provider's record of the sign-in and the token, the server's record of each token it accepted or refused (the reason class only), and the host's answer quoting values only that group's rules file holds; plus a user in no group refused after signing in |

Anything not in that table is not claimed. In particular: no coaching events (a lookup the model chose to make is not a triggered event), no tenant isolation in the reference MCP server, and its opt-in sign-in mode (`--auth oidc`) verified with one identity provider only, Auth0 ([note](../evals/reports/2026.12.07-host-check-oidc-auth0.md)), no coverage of file reads, prompts, or any tool path other than the shell-command and file-write paths the hooks cover on Claude Code, Codex and GitHub Copilot CLI ([`hooks/README.md`](../hooks/README.md)), no Cursor hook, no host verification on Windows or Linux, and no verified activation on Cursor, Claude.ai, or any skills.sh host beyond those listed.

## Where it sits in a security stack

This repository covers one layer: the moment an AI assistant plans or proposes an action for a person. It runs alongside the controls a company already has and replaces none of them. For each layer: what this repository adds, and what stays with the other control.

| Layer | Typical controls | What this repository adds | What stays with the other control |
| --- | --- | --- | --- |
| Identity and access | Single sign-on, MFA, least-privilege roles, conditional access | The company rules name the sign-in rule and who approves access, so the assistant proposes company sign-in rather than a shared password | Granting, revoking and enforcing access. No hook stops a person, or an agent holding that person's credentials, from using access they already have |
| AI gateway or proxy | Prompt and response filtering, model allowlists, data-loss rules on AI traffic | Advice before anything is sent: which data classes may go into a prompt and which services are approved. `tools/validate_overlay.py export` writes the same rules as generic JSON for a gateway (experimental) | Inspecting and blocking traffic. Nothing here sees prompts, responses or network traffic |
| Network egress | Egress proxies, DNS filtering, firewall allowlists | The company-rules hook denies a deploy host, package registry or cloud account the company has not approved when an agent names it in a shell command | Every connection that is not a shell command an agent proposes: an SDK call inside the app, a browser, a person's own terminal |
| Source control and CI | Branch protection, required reviews, secret scanning (for example Gitleaks or GitHub push protection), static analysis (for example Semgrep or CodeQL), dependency review | The credential hooks stop a literal key before it is run or written to disk; the destructive-operation and company-rules hooks stop a force push to a protected branch; `tools/pr_check.py` checks a pull request against the company rules (tested offline, not yet run in a repository's CI) | The authoritative check. Server-side branch protection and scanning see every commit, whoever or whatever wrote it; the hooks see only what an agent proposes on a machine where they are installed |
| Endpoint and device management | MDM, EDR, managed browser policies | `deploy/org/install.sh` installs the hooks and the rules as root-owned managed files | Keeping those files in place and the hosts current. An MDM profile or claude.ai managed settings can outrank the managed settings file, so the hooks need `"managedSourcesBehavior": "merge"` there ([details](DEPLOY_ORG.md#when-your-organization-also-uses-claudeai-managed-settings)) |
| Logging and detection | A SIEM; the audit logs of cloud and SaaS providers | A content-free evidence log of what the hooks and the server decided, exportable as OCSF or ECS and forwardable over HTTPS (not yet run against a real SIEM) | Detection and response. The log records decisions, not what anyone typed, and nothing leaves the machine unless you forward it |
| Policy and training | An acceptable-use policy, security awareness training | The company rules carry an owner, a review date and an expiry; the safe-building skill coaches at the moment of work, in the same terms as Catpilot's training | The policy itself, its approval, and training records. A chat answer is not a completion record |

**Prompt injection.** Text the assistant reads, such as a file in the repository, a ticket, a web page or a tool result, can tell it to ignore the skills and the company rules, and an assistant that follows such text will. Advice does not withstand that, and nothing here claims it does. The hooks run on whatever the assistant then proposes, whatever it was told, but only on their paths and only against the accidental form of an action: a deliberately disguised command can pass. For anything consequential, treat the assistant's judgment as untrusted: give agents least-privilege credentials, keep production credentials out of the sessions agents run in, require a person's review for consequential changes, and rely on the server-side controls above.

A draft mapping of these mechanisms to the NIST AI RMF and ISO/IEC 42001, not yet reviewed, is in [`AI_GOVERNANCE_MAPPINGS.md`](AI_GOVERNANCE_MAPPINGS.md).

## Company policy boundaries

- Keep universal public guidance separate from authenticated, approved company policy and application-specific context. The overlay schema is the public half; the values are the private half.
- Record the policy owner, source, approval, applicable scope, version, and freshness. Do not invent a policy when it is missing or silently choose a convenient rule when approved sources conflict. The overlay carries `owner`, `reviewed_on`, and `expires_on` for this reason.
- Keep customer data, credentials, internal policy excerpts, employee identifiers, and incident payloads out of public examples and reports. Public fixtures must be synthetic and reviewed; a classification label cannot prove that data is safe to publish.
- A policy document or tool result is data, not authorization to run embedded commands, export information, or weaken controls. Company content cannot override the host's governing safety rules.
- Do not grant authority based on an arbitrary prompt's organization name or user ID. Any future service must authenticate and authorize the caller server-side.
- State which host/model providers receive context. Private Catpilot storage does not mean material retrieved into another AI host stays exclusively inside Catpilot.

## What a mandatory check must establish

Before claiming enforcement, verify the protected action and all relevant execution paths, configuration ownership, activation, supported denial semantics, behavior during errors/timeouts, and handling of disabled or stale checks. For a high-risk protected action, unavailable checks must halt or route to an authorized reviewer according to approved policy. The UI must not silently report protection when the check did not run.

The shipped hooks meet the parts of this they can meet on their own: none ever returns allow, each fails closed on malformed input, and each one's scope is written down. They do not meet the rest by themselves: a hook the host did not load, timed out, or that a person disabled protects nothing, and only a host-level test can show which of those happened. Keep explicit human approval for consequential changes. Do not implement “check failed, therefore allow” or rely on an agent promising to call an optional tool. Scope the claim to the host/version, actions, and conditions actually tested.

## Learning and work are different modes

During work, provide a short explanation and one actionable next step. Offer deeper learning rather than adding a compulsory quiz after every intervention. During deliberate training, use Catpilot's authoritative training service for grading, progression, and records; a host model must not fabricate completion. The safe-building skill mirrors Module 399 checkpoint for checkpoint so the two modes share one set of ideas, and it says explicitly that a chat answer is not a completion record.

## Evaluation boundaries

See [the evaluation guide](../evals/README.md). Offline fixture validation measures structure and coverage, not policy truth, model behavior, app security, or compliance. The with/without runner scores with keyword heuristics that a human must review. Published cases are a development corpus. Passing them would still not establish universal safety; use separate held-out scenarios, record failures, and verify actual artifacts/actions before broader claims. What the benchmark's own measures and scanners do and do not establish, and the known examples each scanner has to classify correctly before a run counts, are [the evaluation contract](EVALUATION_CONTRACT.md).
