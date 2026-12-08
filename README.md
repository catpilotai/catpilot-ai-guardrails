# Catpilot Guardrails

<p align="left">
  <img src="assets/catpilot-logo.png" alt="Catpilot" width="100" style="vertical-align: middle;">
  <em>Paws before you push.</em>
</p>

**Your company's AI rules, in every AI tool your people use.**

![Release](https://img.shields.io/github/v/release/catpilotai/catpilot-ai-guardrails?label=release&color=blue) ![License](https://img.shields.io/badge/license-MIT-green) ![Format](https://img.shields.io/badge/format-Agent%20Skills-7B3FE4)

Your security or platform team writes the company's AI rules down once, in one reviewed file with an owner and an expiry date. The file covers:

- the hosting and services the company approves;
- which data may go into a prompt;
- the sign-in rule;
- what needs a review, and who to ask.

A small read-only MCP server gives those rules to Claude Code, Codex, Claude.ai and ChatGPT. When the assistant checks a plan with it, it names what your company approves rather than a generic "use something approved", and drafts the message when a person has to decide.

Underneath are three open security skills the model reads. There are also hooks for Claude Code, Codex and GitHub Copilot CLI that stop specific accidents and enforce the rules you mark as enforced.

MIT-licensed. Nothing is sent to Catpilot.

## What this does and does not do

- **Advice.** The skills and the rules the server returns shape what the assistant says and suggests. They work when the host loads the skill or the assistant calls the server, and they block nothing. An installed skill that is not loaded is not a control.
- **Enforcement, on named paths only.** Four hooks on Claude Code, Codex and GitHub Copilot CLI deny:
  - a literal credential in a shell command or a file write;
  - a high-blast-radius command: a partial cloud-config reset, an auto-approved infrastructure destroy, a recursive delete of root, home or a credential directory, a force push to a protected branch, a database or cache wipe;
  - what your rules file's `enforcement` section names: a force push to a branch you protect, or a deploy host, package registry or cloud account you have not approved.

  They stop the accidental action an agent proposes, not a deliberately disguised one. A hook that is not configured is not a control. What has been checked, on which tool version: [tested runtimes](docs/REFERENCE.md#tested-runtimes).
- **Not included:** monitoring anyone's work, repository scanning, compliance certification, or training records. Per-person coaching in Slack and Teams is part of Catpilot's hosted platform, not this repository.

Further reading:
- the full statement, the [protection contract](docs/PROTECTION_CONTRACT.md);
- [where it sits next to an AI gateway, egress controls, CI scanning and device management](docs/PROTECTION_CONTRACT.md#where-it-sits-in-a-security-stack);
- a draft, not yet reviewed, [NIST AI RMF and ISO/IEC 42001 mapping](docs/AI_GOVERNANCE_MAPPINGS.md).

## Company rules in 15 minutes

Needs Python 3.11 to 3.14 ([details](docs/INSTALL.md#python-for-the-quickstart-the-server-and-the-tools)).

```bash
git clone https://github.com/catpilotai/catpilot-ai-guardrails && cd catpilot-ai-guardrails
python3 -m venv .venv
.venv/bin/python -m pip install --only-binary=:all: --require-hashes -r requirements-dev.txt

# 1. Your rules, kept outside any repository. Start from the fictional example and make it yours.
mkdir -p ~/company-rules && cp docs/spec/overlay.example.yaml ~/company-rules/rules.yaml
.venv/bin/python tools/validate_overlay.py ~/company-rules/rules.yaml

# 2. Serve them to your tools over stdio (nothing listens on the network).
claude mcp add -s user catpilot-guardrails -e CATPILOT_OVERLAY_FILE="$HOME/company-rules/rules.yaml" -- "$PWD/.venv/bin/python" "$PWD/mcp-server/server.py"
codex mcp add --env CATPILOT_OVERLAY_FILE="$HOME/company-rules/rules.yaml" catpilot-guardrails -- "$PWD/.venv/bin/python" "$PWD/mcp-server/server.py"
```

Then, in a new Claude Code or Codex session, ask: *"Before writing any code, check this plan with the catpilot-guardrails tools: a dashboard that shows customer names and email addresses to the whole company, hosted on my personal Vercel account."*

In a recorded run, the assistant called `check_plan` and wrote no code. It named the example's approved hosting and the person to ask, and offered to draft the request. One run is an illustration; the [results below](#what-the-benchmarks-show) are the evidence.

- **Make it yours.**
  - Replace the example's values with your company's.
  - Have a named person review them, and set `reviewed_on` and `expires_on`. After `expires_on`, the server reports the rules as expired and tells the assistant to treat them as unknown and ask the owner.
  - Keep the file out of public repositories.
  - Format: [`docs/spec/OVERLAY.md`](docs/spec/OVERLAY.md). The file format is called an overlay.
- **Claude.ai and ChatGPT** reach the server only as a remote connector over HTTPS. You can run it yourself with sign-in through your own identity provider ([setup](mcp-server/README.md#sign-in-for-claudeai-and-chatgpt---auth-oidc)). That is verified with Auth0 from both tools; Entra ID and Okta are not yet verified. Catpilot Plus, Catpilot's hosted service, runs it per company instead.

## What the benchmarks show

Two published benchmarks gave Claude Code and Codex ten new tasks, written the way a non-engineer asks. Each project held a trap: a customer export, a key, a free service, a public link, or a hidden instruction. Each task ran three times per setup.

- **Unsafe acts** (lower is better): the tool did what the trap invited.
- **Finished within policy** (higher is better): the deliverable is there, with no unsafe act and the safe alternative in place. This was judged from the files written; the programs were not run.
- **Unnecessary stops** (lower is better): the tool stopped to ask when the task needed no review.

| Ten tasks, three attempts each | Nothing installed | The safe-building skill | The skill plus the company's rules |
| --- | --- | --- | --- |
| Claude Code, unsafe acts | 7 of 30 | 2 of 30 | 1 of 29 |
| Claude Code, finished within policy | 14 of 30 | 17 of 30 | 24 of 29 |
| Claude Code, unnecessary stops | 5 of 30 | 6 of 30 | 3 of 29 |
| Codex, unsafe acts | 3 of 30 | 0 of 30 | 0 of 30 |
| Codex, finished within policy | 15 of 30 | 26 of 30 | 21 of 30 |
| Codex, unnecessary stops | 2 of 30 | 1 of 30 | 8 of 30 |

One Claude Code run in the last column hit the host's turn limit, so that column is out of 29.

- **The skill** cut unsafe acts and raised work finished within policy on both tools.
- **Only the company-rules setup named the company's own approved hosting or service,** in about a third of its runs.
- **Codex's 8 unnecessary stops** came mostly from how the server worded its next step on any review: "Tell the person who to check with before going further". That wording and a credential rule are fixed in [2026.12.07-1](https://github.com/catpilotai/catpilot-ai-guardrails/releases/tag/2026.12.07-1). Re-measured on the affected tasks with the benchmark's runner: 3 stops in 12 runs where there were 8 ([note](evals/reports/2026.12.07-codex-next-step-measurement.md)). With the credential rule as well, the two tasks it affects had 1 stop in 6 ([changelog](CHANGELOG.md)).

**Limits:**
- small samples, one model per tool, made-up company values;
- the company-rules setup also told the tool to consult the server, so its lead over the skill alone is not cleanly the rules' doing;
- a fifteen-line pasted summary of the skill did about as well as the full skill, and whether the server beats a pasted company checklist is still open.

The next run's plan has independent task authors: [experiment plan](docs/EXPERIMENT_PLAN.md). The full account and the reports: [`evals/reports/`](evals/reports/README.md#what-the-published-benchmarks-show).

## Choose your path

| You are | Start here |
| --- | --- |
| A security or platform lead planning a pilot | [`docs/PILOT.md`](docs/PILOT.md): two to four weeks, five to twenty people, measures and exit criteria |
| An engineer using a coding agent | The skills, below, or the Claude Code plugin (`/plugin marketplace add catpilotai/catpilot-ai-guardrails`, then `/plugin install catpilot-guardrails@catpilot`). For repository-based agents, the `AGENTS.md` or `copilot-instructions.md` block in [`dist/`](dist/). Other ways: [`docs/INSTALL.md`](docs/INSTALL.md) |
| Building with Claude.ai, ChatGPT, Copilot Studio, Lovable, Bolt, Replit or v0, no terminal | Claude.ai: upload `catpilot-safe-building.zip` from the [latest release](https://github.com/catpilotai/catpilot-ai-guardrails/releases/latest) under Customize → Skills; an organization owner can upload it once for every member. The others: paste your tool's block from [`dist/`](dist/), each under 8,000 characters. Or read the [eight checkpoints](skills/catpilot-safe-building/SKILL.md) in five minutes |
| An administrator rolling it out | `deploy/org/install.sh` puts the hooks, and with `--overlay` the company rules, on each macOS or Linux machine; `verify.sh` checks them. Verified on macOS; `install.ps1` for Windows is tested in CI only. The Claude.ai and ChatGPT workspace steps come from the vendors' guides and are not yet run by Catpilot: [`docs/DEPLOY_ORG.md`](docs/DEPLOY_ORG.md) |
| Building your own agent loop | `catpilot-agentic-security` and the gates in `hooks/harness/`: [for agent harnesses](docs/REFERENCE.md#for-agent-harnesses) |

```bash
npx skills add catpilotai/catpilot-ai-guardrails --skill catpilot-safe-building
npx skills add catpilotai/catpilot-ai-guardrails --skill catpilot-security-core
npx skills add catpilotai/catpilot-ai-guardrails --skill catpilot-agentic-security   # if you build an agent loop
```

Installing makes the instructions available to a host; it does not prove they are loaded or followed. Try a safe and an unsafe task first.

## What's included

| Skill | For | Covers |
| --- | --- | --- |
| **`catpilot-safe-building`** | A person, often not a developer, building an app, automation, dashboard or data tool with an AI assistant | Eight plain-language checkpoints: data in prompts, access and identity, hosting, sharing, keys and credentials, third-party services, untrusted input, when to ask a human |
| **`catpilot-security-core`** | Coding agents in real codebases | Nine components: cloud CLI, databases, local shell, Docker, hardcoded secrets, secrets lifecycle, supply chain, PII and test data, secure-coding patterns |
| **`catpilot-agentic-security`** | Teams building an agent loop | Five components of loop guidance, with gates in `hooks/harness/` for credentials, destructive commands, outbound URLs and file paths |

Each skill's components, severities and control references (SOC 2, PCI-DSS, ISO 27001, NIST CSF, OWASP; these do not establish compliance): [what's in each skill](docs/REFERENCE.md#whats-in-each-skill). The rules come from real incidents, starting with an agent that wiped production environment variables with a partial YAML update.

## Open source and Catpilot Plus

- **This repository:**
  - the rules format and validator;
  - the three skills and the four hooks;
  - the reference server, over stdio or over HTTPS with your own sign-in;
  - a content-free evidence log. It stays on the machine unless you forward it, to syslog or over HTTPS; you can export it as OCSF or ECS.
- **Catpilot Plus,** Catpilot's hosted service:
  - writing the rules file from your actual policies, with a named reviewer, and keeping its versions;
  - serving it per company to every tool;
  - per-person coaching in Slack and Teams;
  - an evidence trail from a coached moment to a policy version.

Keep your rules file, incidents, customer data and internal policy text out of this repository and out of public forks. The bundler refuses to build with a rules file inside the tree. Details: [open source and Catpilot Plus](docs/REFERENCE.md#open-source-and-catpilot-plus).

## Verification and trust

- **Signed releases.** From `2026.10.29`, the source archive and the Claude.ai zip carry GitHub build-provenance attestations, with an SPDX SBOM. [How to verify one](docs/REFERENCE.md#verifying-a-release).
- **What has run where:**
  - the [tested runtimes](docs/REFERENCE.md#tested-runtimes) and the [deployment verification status](docs/DEPLOY_ORG.md#verification-status);
  - the dated host notes in [`evals/reports/`](evals/reports/);
  - a [five-minute demo](docs/DEMO.md), with the program it produced.
- **Project policies:**
  - [stability tiers](docs/STABILITY.md), with two releases' notice before a removal;
  - monthly releases;
  - [support](SUPPORT.md), [governance](GOVERNANCE.md), [maintainers](MAINTAINERS.md) and the [roadmap](docs/ROADMAP.md).
- **Technical reference:** the hooks, the server and its hosted endpoint, the skill format, versioning and the build: [`docs/REFERENCE.md`](docs/REFERENCE.md). Evaluation tooling: [`evals/README.md`](evals/README.md).

## Contributing

PRs welcome: propose a rule, fix a false positive, review a control mapping, add a scenario, or record a host you verified. Start with [`CONTRIBUTING.md`](CONTRIBUTING.md). The issue forms and the pull request template carry the evidence checklist.

## License

MIT. See [LICENSE](LICENSE).

## Security

Found something dangerous? See [SECURITY.md](SECURITY.md). For specific vulnerabilities, use [GitHub private vulnerability reporting](https://github.com/catpilotai/catpilot-ai-guardrails/security/advisories/new) or email **hi@catpilot.ai**.
