# AI-governance mappings (draft)

Status: **draft, not reviewed.** Catpilot wrote this mapping on 2026-12-06. Nobody has yet reviewed it against the standards, and it stays marked as a draft until a named reviewer does. Do not cite it as an assessment.

- **NIST AI RMF:** mapped against *Artificial Intelligence Risk Management Framework (AI RMF 1.0)*, [NIST AI 100-1](https://doi.org/10.6028/NIST.AI.100-1), January 2023. Each subcategory's wording below is quoted from it.
- **ISO/IEC 42001:2023:** mapped against the Annex A control titles only, as two independently published control lists give them. The standard's own text, the control descriptions and the implementation guidance in Annex B, was not consulted, because it is not freely available. A reviewer with the standard needs to check each row.

## How to read it

These frameworks describe how an organization governs AI. This repository is not an AI management system, and installing it does not make an organization conformant with either. It can serve as one control, or produce evidence for one, inside a program the organization owns. Each row says which part of the repository relates to the subcategory or control, how far that goes, and what stays with the organization.

- **Supports:** the mechanism does part of what the control asks, on the hosts and paths where it is installed and verified ([protection contract](PROTECTION_CONTRACT.md)).
- **Evidence:** the mechanism produces a record that can show the control operating.
- **Partial:** it touches the control, but less than "supports" suggests; the row says how.

None of the three means the control is met.

Most of what maps is the company rules file (a named owner, a review date and an expiry; approved hosting and services, data classes, the sign-in rule, review triggers and who to ask), the hooks and the evidence log, not any one skill. That is why these mappings live here and not in the components' `control_mappings`, which the [skill format](spec/SKILL_FORMAT.md) limits to five frameworks.

## NIST AI RMF 1.0

| Subcategory | What in this repository relates to it | How far | What stays with the organization |
| --- | --- | --- | --- |
| GOVERN 1.4: "The risk management process and its outcomes are established through transparent policies, procedures, and other controls based on organizational risk priorities." | The company rules file, which people can read and the assistant is served; the hooks, whose scope is written down in the [protection contract](PROTECTION_CONTRACT.md) | Supports, for decisions an AI assistant helps make | The risk management process and its priorities |
| GOVERN 1.5: "Ongoing monitoring and periodic review of the risk management process and its outcomes are planned and organizational roles and responsibilities clearly defined, including determining the frequency of periodic review." | `owner`, `reviewed_on` and `expires_on` in the rules file: the validator will not build from an expired file, the server stops using an expired file's values and reports its expiry and owner, and the session-start hook tells the model and the person the rules have expired; `tools/evidence_summary.py` for a weekly review | Supports the review cycle of the rules file; evidence of its review dates | Setting the review frequency and doing the review |
| GOVERN 2.1: "Roles and responsibilities and lines of communication related to mapping, measuring, and managing AI risks are documented and are clear to individuals and teams throughout the organization." | The rules file names its owner and whom to ask about each topic; when `check_plan` returns `ask_a_human`, the assistant names that person | Supports, while someone works with an assistant | Defining the roles |
| GOVERN 2.2: "The organization's personnel and partners receive AI risk management training to enable them to perform their duties and responsibilities consistent with related policies, procedures, and agreements." | `catpilot-safe-building` coaches in the same terms as Catpilot's training module 399 | Partial: reinforcement at the moment of work, not training | Training and its records. A chat answer is not a completion record |
| GOVERN 4.1: "Organizational policies and practices are in place to foster a critical thinking and safety-first mindset in the design, development, deployment, and uses of AI systems to minimize potential negative impacts." | The three skills | Supports, as advice the assistant may or may not follow | The policies and practices |
| GOVERN 4.3: "Organizational practices are in place to enable AI testing, identification of incidents, and information sharing." | The benchmark harness (`tools/bench.py`), the host checks in `evals/host-check/`, and the evidence log with its OCSF and ECS export | Supports testing of the guardrails themselves; evidence | Incident identification and information sharing |
| GOVERN 6.1: "Policies and procedures are in place that address AI risks associated with third-party entities, including risks of infringement of a third-party's intellectual property or other rights." | Approved hosting and services in the rules file; the company-rules hook for a deploy host, package registry or cloud account the company has not approved | Supports, for the services an assistant proposes; the hook only for the shell commands it reads | Third-party risk assessment and contracts. Nothing here addresses intellectual property |
| MAP 3.5: "Processes for human oversight are defined, assessed, and documented in accordance with organizational policies from the GOVERN function." | The review triggers in the rules file; `check_plan` returns `requires_review` and `ask_a_human`; a hook rule in `ask` mode puts the decision to the person | Supports | Deciding when oversight is required and who gives it |
| MAP 4.2: "Internal risk controls for components of the AI system, including third-party AI technologies, are identified and documented." | The protection contract, the [tested-runtimes table](REFERENCE.md#tested-runtimes) and the [verification status](DEPLOY_ORG.md#verification-status): which control exists, on which host and path, verified when | Evidence | Documenting the organization's other controls |
| MEASURE 2.7: "AI system security and resilience – as identified in the MAP function – are evaluated and documented." | The verification notes in `evals/reports/`; `deploy/org/verify.sh` on each machine | Evidence about the guardrails, not about the AI systems | Evaluating the AI systems themselves |
| MEASURE 3.1: "Approaches, personnel, and documentation are in place to regularly identify and track existing, unanticipated, and emergent AI risks based on factors such as intended and actual performance in deployed contexts." | `unknown_policy` counts in the evidence log show where the rules have no answer; a rule in `monitor` mode counts what it would have stopped | Supports; evidence | Tracking the risks and acting on what the counts show |
| MEASURE 3.3: "Feedback processes for end users and impacted communities to report problems and appeal system outcomes are established and integrated into AI system evaluation metrics." | The [pilot guide](PILOT.md)'s reports of unnecessary stops; a hook's false positive is resolved by a person, never by the agent | Partial | The feedback channel and the appeal process |
| MANAGE 1.3: "Responses to the AI risks deemed high priority, as identified by the MAP function, are developed, planned, and documented. Risk response options can include mitigating, transferring, avoiding, or accepting." | Enforcement rules in `block`, `ask` or `monitor`; an exception in the rules file records an accepted risk with the approving role and an expiry date | Supports | Choosing the response |
| MANAGE 4.1: "Post-deployment AI system monitoring plans are implemented, including mechanisms for capturing and evaluating input from users and other relevant AI actors, appeal and override, decommissioning, incident response, recovery, and change management." | The evidence log, its export and its forwarding; exceptions as the recorded override | Partial; evidence | The monitoring plan, incident response and recovery |

## ISO/IEC 42001:2023, Annex A

The standard's text was not consulted; see the status at the top.

| Control | What in this repository relates to it | How far | What stays with the organization |
| --- | --- | --- | --- |
| A.2.2 AI policy | The rules file holds the parts of an AI policy an assistant can act on: approved hosting and services, data classes, the sign-in rule, review triggers and whom to ask | Supports: it carries part of the policy and is not the policy | Writing and approving the AI policy |
| A.2.4 Review of the AI policy | `owner`, `reviewed_on` and `expires_on`; the validator will not build from an expired file, the server stops using its values, and the session-start hook says the rules have expired | Supports the review of the rules file; evidence of its review dates | Reviewing the policy itself |
| A.3.2 AI roles and responsibilities | The owner and the per-topic contacts in the rules file | Supports | Defining and allocating the roles |
| A.3.3 Reporting of concerns | When a plan needs a review, the assistant names the contact and drafts the message | Partial: inside an assistant session only | The reporting process |
| A.6.2.8 AI system recording of event logs | The evidence log records the decisions of the hooks and the server, with no prompt or command text; a hash chain and forwarding are opt-in | Partial: it logs the guardrails' decisions, not the AI systems' events | Event logging for the AI systems |
| A.9.2 Processes for responsible use of AI systems | The skills, `check_plan` and the hooks can each be part of such a process for AI assistants | Supports | Defining the process |
| A.9.4 Intended use of the AI system | The hooks keep a coding agent inside the boundaries they cover: no literal credentials, no high-blast-radius commands, no force push to a protected branch, no unapproved deploy host, registry or cloud account | Supports, on the hooks' paths only | Defining intended use, and checking it on every other path |
| A.10.3 Suppliers | Approved hosting and services in the rules file; the company-rules hook for an unapproved deploy host, package registry or cloud account | Supports, for choices an assistant proposes | Evaluating suppliers and the agreements with them |

## Not mapped

A subcategory or control with no row has nothing in this repository worth claiming against it. Examples: AI system impact assessments (ISO/IEC 42001 A.5), data for AI systems (A.7), and the GOVERN 3 and GOVERN 5 categories of the AI RMF.

## Reviewing this mapping

A reviewer marks each row they checked with the edition they checked it against and their name, in a pull request. A row that does not hold up is removed, not weakened. When every row has been reviewed, the status at the top changes to say who reviewed it and when.
