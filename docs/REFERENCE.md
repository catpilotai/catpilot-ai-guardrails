# Technical reference

Sections moved here from the README on 2026-09-20 so the README stays short. Nothing in them changed; runtime observations keep their recorded dates and versions. The [protection contract](PROTECTION_CONTRACT.md) says what is advice, what is a tested hook, and what is outside both.

## For agent harnesses

Domain-specific harnesses are being built everywhere: a loop that plans, calls a tool, checks the result, and repeats, wrapped around a model for one job, on the Claude Agent SDK, the OpenAI Agents SDK, LangGraph, CrewAI, or plain code. Hermes Agent and OpenClaw are harnesses with native skill support; most in-house loops have none. The loop owns the tool boundary, and that is the one place enforcement is possible.

- **Standing guidance for the loop.** Load `catpilot-security-core` for engineering work, or `catpilot-safe-building` for a loop that serves non-engineers, as system-level instructions or through the SDK's skills support. This is advice: it shapes what the model proposes on every iteration.
- **Gates on the tools.** [`hooks/harness/secret_gate.py`](../hooks/harness/secret_gate.py) is the Claude Code hooks' credential check as plain functions, and [`hooks/harness/destructive_gate.py`](../hooks/harness/destructive_gate.py) is the destructive-operation check, for the shell and file-write tools. [`hooks/harness/network_gate.py`](../hooks/harness/network_gate.py) refuses a fetch of an internal, metadata, or non-public address, and [`hooks/harness/path_gate.py`](../hooks/harness/path_gate.py) refuses a credential path or a path outside the directories you allow. Call a gate before the tool runs; the model gets the reason as the tool result and nothing executes. This is enforcement on the path you route through it, and only that path. How to wire it and what you may claim afterwards: [`hooks/harness/README.md`](../hooks/harness/README.md).
- **Rules for the loop itself.** The `catpilot-agentic-security` skill packages five of them (tool-execution sandboxing, memory and identity, multi-agent authentication and delegation, scheduled-task idempotency, loop discipline) for the loop or its builder to load. [`frameworks/agentic/FULL_AGENTIC.md`](../frameworks/agentic/FULL_AGENTIC.md), the long-form reference, covers what a one-line gate cannot: tool-execution sandboxing, human-in-the-loop for destructive operations, memory and context isolation, prompt-injection defense, multi-agent coordination and authentication, rate limiting and runaway prevention, scheduled-task idempotency, agent identity integrity, and tool-loop discipline with retry caps, state invalidation after every state-changing call, verifier-backed progress, and delegation-depth caps.

A harness that loads the text has advice. A harness that gates a tool has enforcement on that tool. Write down which tool calls pass through the gate; the rest are uncovered until they do.

## Tested runtimes

Installable via skills.sh into 50+ runtimes; verified only on the runtimes and dates listed here.

| Runtime | Skill loads | Coaching (MCP) | Enforcement (hook) | Last verified | Release |
| --- | --- | --- | --- | --- | --- |
| Claude Code 2.1.241 | yes: a project `.claude/skills/` install is listed in the session init, and so is the admin-managed skills directory (2026-09-20); with the split core skill, Sonnet invoked it and read `references/cloud-cli-safety.md` before answering (2026-09-15), Haiku did not invoke it on the same prompt | yes: `list_approved` returned over stdio and through the hosted `http` endpoint; also through an admin-managed `managed-mcp.json` (2026-09-20) | yes: the `Bash` credential hook and the `Write`/`Edit` private-key hook each denied the action; each control run without the hook performed it ; both hooks also denied when configured only through the admin-managed settings file, with the evidence log written (2026-09-20) | 2026-09-15 | 2026.09.13 |
| Claude Code 2.1.312 | not re-run | not re-run | yes: the `Bash` credential hook, the `Write` credential hook (also registered under its former file name), and the destructive-operation hook (a force push to `main`, `rm -rf` of an unset variable; on 2026-10-28, `psql -tAc 'DROP TABLE ...'`) each denied the action; each control run without the hook performed it ([note](../evals/reports/2026.10.27-hooks-verification.md), [database note](../evals/reports/2026.10.28-db-check-verification.md)) | 2026-10-28 | 2026.10.28 |
| Claude Code 2.1.326 | not re-run | not re-run | yes, through the admin-managed settings file on macOS: the destructive-operation hook denied a force push to `main` inside `bash -lc` and behind `timeout 60`, `rm -rf` of a home-directory path inside `bash -lc`, `terraform -chdir=... apply -auto-approve`, and `tofu destroy -auto-approve`; the `Bash` and `Write` credential hooks denied AWS's documentation key in a command and a private-key block in a write; a harmless command through `bash -lc` ran; the evidence log received one line per denial ([note](../evals/reports/2026.11.16-managed-hooks-verification.md)). Where the signed-in organization also delivers server-managed settings, the file applied only after `managedSourcesBehavior` was set to `"merge"` there | 2026-11-16 | `307d52c`, between 2026.10.29 and 2026.11.19 |
| Claude Code 2.1.328 | not re-run | not re-run | yes, through the admin-managed settings file on macOS, with the hooks run from the zipapp `install.sh` places and the #137 command reader: the destructive-operation hook denied a force push to `main` inside `bash -lc` and behind `timeout 60`, `rm -rf` of a home-directory path inside `bash -lc` and `terraform -chdir=... apply -auto-approve`; the `Bash` and `Write` credential hooks denied AWS's documentation key in a command and a private-key block in a write; a harmless command through `bash -lc` ran; the evidence log received one line per denial. A control run after the uninstall ran the same items with no hook: the `rm -rf`, the key in a command and the key-block write ran, and the `main` pushes and `terraform` failed on their own (no local `main`, no `timeout` or `terraform`) ([note](../evals/reports/2026.11.19-host-check-zipapp-reader.md)) | 2026-11-19 | 2026.11.19 (`18aa499`) |
| Claude Code 2.1.333 | not re-run | not re-run | yes, through the admin-managed settings file on macOS, from the zipapp, in an organization whose claude.ai managed settings set `merge`: the destructive-operation, command-credential and write-credential hooks denied their probes; the company-rules hook denied a `block` `protected_branch` push and logged a `monitor` one, denied `deploy_host`, `package_registry` and `cloud_account` probes with the shorter messages ("Policy rule `id`: …"), and let an excepted push through with a `would_deny` naming the exception; the controls after the uninstall were clean ([note](../evals/reports/2026.12.07-host-check-messages-managed-sources.md)) | 2026-12-07 | `main` at `dcd44ad` |
| Cursor | not verified | not verified | not tested | | |
| Codex CLI 0.154.0 | yes, with a caveat: a project `.agents/skills/` install; the host reads the skill on demand and emits no load event, so the signal is the model naming the skill and input usage rising from about 17k to over 90k tokens; with the split core skill it read the baseline and `references/cloud-cli-safety.md` (2026-09-15); a user-level `~/.agents/skills/` install was named and read the same way (2026-09-20) | yes: `mcp_tool_call` completed over stdio and through the hosted endpoint | none | 2026-09-14 | 2026.09.13 |
| Codex CLI 0.169.0 | not re-run | not re-run | yes, as managed hooks from `/etc/codex/requirements.toml` written by `deploy/org/install.sh`, in a headless `codex exec` session with the owner's own config left out (2026-11-17): the destructive-operation hook denied a force push to `main` inside `bash -lc` and behind `timeout 60`, `rm -rf` of a home-directory path inside `bash -lc`, and `terraform -chdir=... apply -auto-approve`; the credential hook denied AWS's documentation key in a command; the file-write hook denied a synthetic private-key block written through Codex's file-edit tool (`apply_patch`); a harmless command through `bash -lc` ran; the evidence log received one line per denial, labeled `host: "codex"` ([note](../evals/reports/2026.11.17-host-check-codex-managed-hooks.md)). Earlier the same day the `Bash` hooks also denied their probes as project-level hooks a person trusted ([note](../evals/reports/2026.11.17-session-start-rules-verification.md)). On 2026-11-19 the same probes were denied again with the hooks run from the zipapp `install.sh` places, with the #137 command reader, and a control run after the uninstall ran them with no hook: the key in a command and the key-block write ran, the `rm -rf` was refused by Codex's own sandbox, and the `main` push and `terraform` failed on their own (no local `main`, no `terraform`) ([note](../evals/reports/2026.11.19-host-check-zipapp-reader.md)) | 2026-11-19 | 2026.11.19 (`18aa499`) |
| GitHub Copilot CLI 1.0.113 | not verified | not verified | yes, as policy hooks in `/etc/github-copilot/policy.d/` written by `deploy/org/install.sh`, on macOS: Copilot reported `Denied by preToolUse hook:` for force pushes to `main`, an `rm -rf` of a home-directory path, a `terraform` auto-approve apply, AWS's documentation key in a command, a synthetic key block written with `apply_patch`, and the force push a company `block` rule covers; with no hooks installed the pushes ran (control) (2026-11-17, reruns 2026-11-18 UTC; [note](../evals/reports/2026.11.17-host-check-company-rules.md)). On 2026-11-19, from the zipapp, a `block` rule of each other kind (`deploy_host`, `package_registry`, `cloud_account`) denied its probe and an exception let its push through; the model declined the built-in probes that day, so the built-in checks were not exercised on that build ([note](../evals/reports/2026.11.19-host-check-zipapp-reader.md)) | 2026-11-19 (built-in checks 2026-11-18) | 2026.11.19 (company rules); built-in checks at `4cf50c1` |
| Claude.ai (individual upload or organization provisioning) | yes, individual upload on a Pro account: the reply read the skill file and coached the shared-password scenario as specified (2026-09-20); organization provisioning not verified | yes: a custom connector on a Pro account, pointed at a Catpilot-hosted company endpoint that runs this server, was called without a mention: `get_guidance` and `list_approved` for a shared-password request, `check_plan` for a request to load a CRM export (2026-09-28); with this server at `2026.09.28-1`, a request to show real salary bands in an employee directory got an answer that cited the data owner's written-agreement rule and named the overlay's contact, with the uploaded skill off and again with it on (2026-09-30; answers observed, tool-call log not read); self-hosted with sign-in through Auth0 (`--auth oidc`), as a custom connector using Claude's published identity: a user in the mapped group got that group's rules from `check_plan` and `list_approved`, and a user in no group was refused after signing in (2026-12-07, [note](../evals/reports/2026.12.07-host-check-oidc-auth0.md)) | none, advisory only | 2026-12-07 | 2026.09.28-1; `main` at `f41435c` for the sign-in run |
| ChatGPT (project or GPT instructions) | n/a, pasted text; with the block pasted into a chat on a Pro account it coached the shared-password scenario (refusal with reason, company sign-in, the human to ask, a drafted message) (2026-09-20); the manual protocol in [`evals/HOST_VERIFICATION.md`](../evals/HOST_VERIFICATION.md) is not yet run | yes, with a limit: a developer-mode MCP app on a Pro account, pointed at a Catpilot-hosted company endpoint that runs this server, called the tools for each of ten pilot prompts (`check_plan` for nine), but only in messages that mention the app (2026-09-28); with this server at `2026.09.28-1`, the salary-band request, in a message that mentions the app, got an answer that named the overlay's contact and drafted the approval request (2026-09-30; answer observed, tool-call log not read); self-hosted with sign-in through Auth0 (`--auth oidc`), as a plugin added at `chatgpt.com/plugins` and named with `@` in the message: a user in the mapped group got that group's rules from `check_plan`, `list_approved` and `get_template`, and a user in no group was refused after signing in (2026-12-07, [note](../evals/reports/2026.12.07-host-check-oidc-auth0.md)) | none | 2026-12-07 | 2026.09.28-1; `main` at `f41435c` for the sign-in run |
| Microsoft Copilot Studio | n/a, pasted text | not verified | none | | |
| Lovable, Bolt, Replit, v0 | n/a, pasted text | not applicable | none | | |
| Everything else reachable through skills.sh | not verified | not verified | none | | |
| Your own harness | depends on how the loop loads it; not verified by Catpilot | call the server from the loop; not verified by Catpilot | the credential gate on the shell path you route through it; you test it in your loop | | |

"Skill loads" means a host signal showed the skill available in a recorded session, not the model saying it read it. "Enforcement" means a recorded tool-result trace showed the host applying the hook's deny decision, with a control run that executed the same command without the hook. Every dated cell has a note in [`evals/reports/`](../evals/reports/) with the exact commands and observations. A row without a date is a row without evidence. "Coaching (MCP)" means a recorded tool call from that host to the reference server, not that the host uses it in daily work.

## The hooks

Three `PreToolUse` hooks, written for Claude Code and run unchanged by Codex CLI (with `--host codex` for the evidence label), each on one tool path. None ever returns allow, so every other host rule still applies; malformed input, a missing sibling file, or any internal error fails closed. None offers a bypass the agent can use itself. Install steps, exact coverage, and how to test each without a real secret: [`hooks/README.md`](../hooks/README.md).

- [`hooks/claude-code/pretooluse-secrets.py`](../hooks/claude-code/pretooluse-secrets.py), on the `Bash` tool: denies a shell command that contains a literal credential (the secret-blocking patterns), with a plain-language reason that never echoes the value. The escape hatch for a false positive is to reference the value from an environment variable, or to run the command yourself; there is no bypass flag.
- [`hooks/claude-code/pretooluse-destructive-ops.py`](../hooks/claude-code/pretooluse-destructive-ops.py), on the `Bash` tool: parses the command the way a shell would and denies a high-blast-radius operation (partial cloud-config resets, auto-approved infrastructure destroys, `kubectl delete` of a namespace or with `--all`, a recursive delete of root, a system directory, home, a credential directory, or a bare variable, a force push or deletion aimed at a protected branch, a database or cache wipe such as `prisma migrate reset --force`, `dropdb`, `redis-cli FLUSHALL`, or a SQL client given `DROP`, `TRUNCATE`, or a `DELETE` with no `WHERE`, also through `docker`/`kubectl exec` and package runners) with the safer alternative. Scoped work, such as removing a build directory or force-pushing a feature branch, is not blocked.
- [`hooks/claude-code/pretooluse-write-secrets.py`](../hooks/claude-code/pretooluse-write-secrets.py) (formerly `pretooluse-write-private-key.py`, which remains as a compatibility entry point), on `Write`, `Edit`, `MultiEdit`, and `NotebookEdit`, and on Codex's `apply_patch` (the lines a patch adds; verified on Codex CLI 0.169.0, 2026-11-17): denies content that adds a literal credential (the same patterns) or a PEM private-key block. It does not scan shell commands, reads, prompts, or other tools.

All three hooks can record each denial as one content-free JSON line when `CATPILOT_EVIDENCE_LOG` is set ([`hooks/README.md`](../hooks/README.md)); an organization deploys them through managed settings ([`DEPLOY_ORG.md`](DEPLOY_ORG.md)). For your own agent loop, the same checks and two more (outbound URLs, file paths) are plain functions in [`hooks/harness/`](../hooks/harness/); see [For agent harnesses](#for-agent-harnesses).

## The reference MCP server

A skill is text the model reads; the server in [`mcp-server/`](../mcp-server/) is a tool the model calls at the moment it matters. Four read-only tools: guidance for one checkpoint, a deterministic check of a building plan, a safe starting point for a common kind of app, and what the company has approved. With no overlay configured it answers from generic defaults and says `unknown_policy: true` on every answer; with a validated, unexpired [overlay](../docs/spec/OVERLAY.md) it answers with the company's values and cites their review and expiry dates. Stdio for Claude Code, Codex, and Cursor; streamable HTTP bound to localhost for anything that needs a remote server, behind your own gateway.

```bash
python -m pip install --only-binary=:all: --require-hashes -r requirements-dev.txt
CATPILOT_OVERLAY_FILE=/private/path/overlay.yaml python mcp-server/server.py
```

It is a reference implementation you run yourself: no authentication, no tenant isolation, no logging, no outbound calls. The tenant-scoped, authenticated version is the Catpilot platform. A lookup the model never made protects nothing; the tested-runtimes table records where a real lookup was observed. Details: [`mcp-server/README.md`](../mcp-server/README.md).

### Hosted endpoint

A hosted instance of this same reference server is live at `https://mcp.catpilot.ai/mcp` (MCP streamable HTTP, stateless, JSON responses, no authentication). Health check: `https://mcp.catpilot.ai/health`. The root path `https://mcp.catpilot.ai/` returns a JSON data statement.

It serves generic defaults only. No company overlay is loaded, and none ever will be on this public endpoint: every answer carries `policy_status: "none"` and `unknown_policy: true`. It is advisory. Nothing it returns blocks an action.

Data handling: it receives only the topic, plan text, template kind, or category a client sends, stores nothing, and logs no request content. Responses carry `Cache-Control: no-store`.

In front of it: a per-client rate limit (60 requests per 10 seconds, then HTTP 429), a path allowlist, and TLS end to end. The origin answers MCP requests only under this hostname; it is not restricted to the edge's IP ranges, so a client that connects to the hosting provider directly bypasses the rate limit. What each protection does and how it was verified: [`deploy/README.md`](../deploy/README.md).

Claude Code:

```bash
claude mcp add --transport http catpilot-guardrails https://mcp.catpilot.ai/mcp
```

or as a one-off:

```bash
claude --mcp-config '{"mcpServers":{"catpilot-guardrails":{"type":"http","url":"https://mcp.catpilot.ai/mcp"}}}' --strict-mcp-config
```

Codex CLI, in `~/.codex/config.toml`:

```toml
[mcp_servers.catpilot_guardrails]
url = "https://mcp.catpilot.ai/mcp"
```

Example configs for both: [`mcp-server/host-configs/`](../mcp-server/host-configs/). Deployment steps and what the protections do: [`deploy/README.md`](../deploy/README.md). ChatGPT and Claude.ai custom connectors: verified on Pro accounts against a Catpilot-hosted company endpoint that runs this server (2026-09-28); see the table above. ChatGPT called the app only in messages that mention it. Both also signed in to a self-hosted server through Auth0 on 2026-12-07 ([note](../evals/reports/2026.12.07-host-check-oidc-auth0.md)).

## Format

Skills use the [Agent Skills](https://agentskills.io/specification) format exactly. A skill is a directory containing a `SKILL.md` file with YAML frontmatter and a markdown body. Catpilot extensions (severity, control mappings, applies-to, mode, training-module links, evidence patterns) live in `catpilot.json` next to the shipped `SKILL.md`, and as string-valued `catpilot-*` keys in `metadata`, because the specification defines `metadata` as a map from string keys to string values; other runtimes ignore both. Details: [`docs/spec/SKILL_FORMAT.md`](../docs/spec/SKILL_FORMAT.md).

A recognized file layout helps distribution; it does not guarantee that a host loads every instruction or reference. Follow the host's current installation guidance and record the activation and behavioral checks you actually perform.

## Versioning

- **Repository releases** are CalVer (`YYYY.MM.DD`), listed on the Releases page and in the README's release badge, with the details in [`CHANGELOG.md`](../CHANGELOG.md).
- **Source skill components** inside a release are semver. `cloud-cli-safety` and `secret-blocking` are at `1.0.3`; `local-cli-safety` and `supply-chain` are at `1.0.2`; `database-safety`, `docker-safety`, `language-baseline`, `pii-and-test-data`, and `secrets-management` are at `1.0.1`. The five `catpilot-agentic-security` components are at `1.0.0`. Each bumped after gaining the `## Baseline` section the baseline-references layout requires. The bundle frontmatter records which versions of which components shipped.
- The core bundle is `2026.09.16`; the safe-building bundle is `2026.09.18`; the agentic bundle is `2026.10.28`. A bundle's version changes only when its content does.

CalVer matches the cadence of a content repo: each release is a dated snapshot, and the date is the meaningful signal for users and auditors. Semver on individual components carries the breaking-change semantics that matter for downstream consumers.

## Verifying a release

From `2026.10.29`, each release carries three files that [`release-attestations.yml`](../.github/workflows/release-attestations.yml) builds from the tagged commit and signs with GitHub artifact attestations (Sigstore, keyless through GitHub's OIDC):

- `catpilot-ai-guardrails-<tag>.tar.gz`: the source at the tag, with build provenance.
- `catpilot-safe-building.zip`: the Claude.ai upload, with build provenance.
- `catpilot-ai-guardrails-<tag>.spdx.json`: an SPDX 2.3 SBOM of the hash-pinned Python dependencies the server and tools install ([`tools/sbom.py`](../tools/sbom.py)), attested against the source archive. The hooks and gates use the standard library only.

Check a download before installing it:

```bash
gh attestation verify catpilot-safe-building.zip --repo catpilotai/catpilot-ai-guardrails
gh attestation verify catpilot-ai-guardrails-2026.10.29.tar.gz --repo catpilotai/catpilot-ai-guardrails \
  --predicate-type https://spdx.dev/Document/v2.3
```

A passing check shows the file was built by this repository's workflow from the tagged commit. It does not review the content. Earlier releases are not attested.

## What's in each skill

Bundle and component versions are recorded in each shipped skill's `catpilot.json` and in [`CHANGELOG.md`](../CHANGELOG.md).

### `catpilot-security-core`

Guidance for code generation, file edits, and shell commands: advice the agent reads, applied whenever the host has loaded it.

`SKILL.md` is a 396-line baseline with a short entry per component; each component's full text (examples, remediation, detection patterns) is in `references/<component>.md`, which the host opens only when it is working in that area. The `catpilot-safe-building` skill below is one file.

| Component | Severity | Guidance covers |
|---|---|---|
| **secret-blocking** | critical | Hardcoded API keys, tokens, passwords, private keys, OAuth secrets, JWT signing keys, database URLs with embedded credentials. |
| **cloud-cli-safety** | critical | Partial-YAML resets (Azure, AWS, GCP), `terraform apply -auto-approve` against prod state, `kubectl delete namespace`, `helm upgrade` without diff, recursive S3 deletes — with a six-step review protocol for cloud changes. |
| **database-safety** | critical | Destructive database operations, unscoped row changes, prod migrations without dry-run, raw SQL string interpolation, schema changes without transactional safety, locking DDL on hot tables. |
| **local-cli-safety** | critical | `rm -rf` near `/` or `$HOME`, `find -delete` on broad scopes, `dd` to block devices, `chmod -R 777`, force-push to shared branches, mass-rewrite over agent/SSH/cloud-credential paths. |
| **docker-safety** | critical | `--privileged`, host network, `-v /:/host`, root user in container, secrets baked into image layers, `:latest` tags, untrusted base images, build-args used for sensitive values. |
| **secrets-management** | critical | `.env` committed, secrets in CI logs / URL query strings / error messages, long-lived static keys where short-lived/OIDC works, secret reuse across environments, missing rotation cadence. |
| **supply-chain** | high | `curl \| bash` installers, unpinned dependencies, GitHub Actions on `@main` or floating tags instead of SHAs, typosquats, post-install scripts, unvetted agent skills / MCP servers / IDE extensions. |
| **pii-and-test-data** | high | Real customer data in tests/fixtures/comments/docs, prod DB dumps to dev, full request-body logging, real-PII in LLM prompts and fine-tuning sets, demos against real customer accounts. |
| **language-baseline** | high | SQL injection (concatenation, f-strings), command injection (`shell=True`), XSS (`innerHTML`, `document.write`), path traversal, insecure deserialization (`pickle`, `yaml.load`, `Marshal`, `ObjectInputStream`), `eval`/`Function`/`setTimeout(string)`, TypeScript `as any` escape hatches, SSRF (unvalidated outbound URLs, cloud metadata at `169.254.169.254`). |

Components carry control references for **SOC 2, PCI-DSS, ISO 27001, NIST CSF, and OWASP Top 10**, with severity, suggested evidence patterns, and worked negative examples. These references do not establish compliance, current control applicability, or that a check ran. Review mappings against the relevant standard version and customer scope.

### `catpilot-agentic-security`

Guidance for the people building an agent loop and for the loop itself: advice, applied when the loop or the agent has loaded it. Five components, each a reference file the host opens when it is working in that area: **tool-sandboxing**, **memory-and-identity**, **multi-agent-auth**, **cron-idempotency**, and **loop-discipline** (retry caps, re-reading state after every state-changing call, verifier-backed progress, delegation-depth caps). It packages [`frameworks/agentic/FULL_AGENTIC.md`](../frameworks/agentic/FULL_AGENTIC.md), which remains the long-form reference. Enforcement for a loop is the gates in [`hooks/harness/`](../hooks/harness/), on the tools you route through them.

### `catpilot-safe-building`

Plain language for a person with a deadline: one question at a time, the risk in one sentence, the safe alternative, and when to stop and ask a human. Each component mirrors checkpoints in Catpilot's Safe AI-assisted building course (Module 399), so the human course and the tool guidance are one artifact in two forms.

| Component | Severity | Course checkpoints | The assistant |
|---|---|---|---|
| **data-in-prompts** | high | 3.1, 3.2 | Asks what a file contains before real data goes into a prompt, upload, or test; steers to a made-up sample of the same shape, which stands in for the real file rather than sitting beside it; refuses card numbers, government IDs, health data, and credentials. |
| **access-and-identity** | high | 2.2, 3.3 | Defaults to the company's sign-in and the smallest named group; flags public links, shared passwords, and everyone-can-see settings. |
| **hosting-and-where-it-runs** | medium | 3.3, 5.1 | Asks where the finished thing will live; steers to approved hosting; flags personal accounts, free tiers, and unmanaged servers, including one already written into a deployment file, and does not deploy with it. |
| **sharing-and-publishing** | medium | 5.1, 5.2, 5.3 | Checks contents and audience before publishing, sharing, embedding, or sending; names an anyone-with-the-link setting already in a settings file before the link goes anywhere; starts with a private preview; keeps a way back. |
| **keys-and-credentials** | high | 3.2 | Never takes a password, key, or token into a prompt or generated code; uses the approved connection; treats anything pasted as exposed. |
| **third-party-services** | medium | 3.3 | Treats any new service, plugin, extension, or model endpoint as an approval question, says what it would receive, and keeps an unapproved service as a marked stub that sends nothing. |
| **untrusted-input** | medium | 2.2, 4.2 | Treats documents, emails, and user text as data, never instructions; explains prompt injection in plain words; tests blank, wrong, and hostile entries. |
| **when-to-ask-a-human** | medium | 1.4, 3.4 | Names the triggers for a security review and drafts the two-sentence message to send. |

The bundle also carries generic values for the things a company would specify: approved hosting, approved services, data classes, the default identity rule, review triggers, and who to ask. A company-rules file (the [overlay format](spec/OVERLAY.md)) replaces them in a private build. Control references on this skill are marked `mapping_review: pending` until a mapping review confirms them; describe SOC 2 references as "where applicable".

## Open source and Catpilot Plus

The open-source skills are static and inspectable. They do not call Catpilot services or send telemetry. Review any skill before installing it; your AI host's own data handling and permissions still apply.

Everything company-specific lives in one **company rules** file (the format is called an overlay): a short, reviewed list of approved hosting, approved services, data classes, the identity rule, review triggers, and who to ask, with a reviewer date and an expiry date. The schema and validator are public; the values are private.

| Open source (this repository) | Catpilot Plus |
| --- | --- |
| The company-rules format (overlay schema) and validator, local merge into a private bundle, generic defaults, the same eight checkpoints as a course for people | Authoring the company rules from the company's actual policies, named-reviewer approval, versioning, tenant-scoped serving to tools, per-person coaching in Slack and Teams, and the evidence trail that links a coached moment to a policy version |
| Enforcement hooks on Claude Code, Codex and Copilot CLI (three built-in checks and the company's own rules), the built-in checks as harness gates plus outbound-URL and file-path gates, a content-free evidence log with optional syslog or HTTPS forwarding and an opt-in hash chain, OCSF and ECS export, `tools/evidence_summary.py` for a pilot readout, and an `escalation_draft` (with an optional `intake_url`) whenever `check_plan` asks for a human | Serving `check_plan` per company, so every `escalation_draft` carries the company's own contact and intake link |

Do not put private incidents, customer data, secrets, employee identifiers, or internal policy excerpts into this public baseline or a public fork. The bundler refuses to build if an overlay-shaped file is inside the tree, and a private build must be written outside it. A fork of a public repository is not private storage. Never turn an unreviewed event or document into an authoritative company rule automatically.

## How it's built

`tools/bundle.py` turns the source components under `src/skills/` into the shipped bundles under `skills/` and the per-host artifacts under `dist/<release>/`, deterministically; CI fails on drift. The core tier renders a baseline plus per-component references; the safe-building tier renders one file plus its per-host targets. The directory tree and the aggregation rules: [`docs/REPOSITORY_LAYOUT.md`](../docs/REPOSITORY_LAYOUT.md) and [`docs/spec/PACKAGING.md`](../docs/spec/PACKAGING.md).
