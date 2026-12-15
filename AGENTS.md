# AGENTS.md

## Forward-Only Contract Discipline

This repository follows a forward-only, confident programming paradigm. This is a binding agent contract: no fallbacks, no backward compatibility, no legacy support, and no compatibility shims. Do not spend design or implementation effort on backward compatibility considerations except for explicit one-off data migrations into the current canonical contract.

Repeat for emphasis because this rule is binding: no fallbacks, no backward compatibility, no legacy compatibility. Delete or reject obsolete code paths, stale schemas, deprecated config, and old persisted shapes instead of preserving them through compatibility layers, dual reads/writes, aliases, or best-effort recovery.

One-off data migrations are allowed only when they move existing persisted data into the current schema in a bounded operation. After migration, remove the bridge and keep only the current contract.

## TAuth

Single-origin authentication service for Goole Identy Service designed for stand-alone front-end apps. See README.md for details

## Document Roles

- AGENTS.md: Read-only workflow + behavior playbook maintained by leads. Agents never edit it during implementation cycles.
- ISSUES.md: Log of newly discovered requests and changes. Each entry records what changed or what was discovered. Located at `.mprlab/ISSUES.md`.
- `.mprlab/<PLAN-ID>-PLAN.md`: Temporary execution plan. Use `.mprlab/PLANNING.md` for the plan ID.

### Document Precedence

- `POLICY.md` (`.mprlab/POLICY.md`) defines binding validation, error-handling, and "confident programming" rules.
- `AGENTS.md` (this file) defines repo-wide workflow, testing philosophy, and agent behavior; stack-specific AGENTS.* guides refine these rules for each technology.
- `AGENTS.*.md` files (in `.mprlab/`) never contradict `AGENTS.md` or `POLICY.md`; if guidance appears inconsistent, defer to `POLICY.md` first, then `AGENTS.md`, and treat the stack guide as a refinement.

### Issue Status Terms

- Resolved: Completed and verified; no further action (`[x]`).
- Unresolved: Needs decision and/or implementation (`[ ]`).
- Blocked: Requires an external dependency or policy decision (`[!]`); must include a `Blocked:` explanation in the issue body.

### Validation & Confidence Policy

All rules for validation, error handling, invariants, and "confident programming" (no defensive checks, edge-only validation, smart constructors, CI gates) are defined in `.mprlab/POLICY.md`. Treat that document as binding; this file does not restate them.

### Build & Test Commands

- Use the repository `Makefile` for local automation. Invoke `make test`, `make lint`, or other documented focused targets instead of running ad-hoc tool commands.
- `make test` runs the canonical test suite for the active stack.
- `make lint` enforces linting rules before code review.
- `make ci` is the full CI gate. Run `make ci` only as the mandatory full CI authority in `.mprlab/POLICY.md` allows.

## Workflow

Operational playbook for working in this repository. Use it to coordinate planning, execution, and delivery. Code style, stack-specific rules, and tooling details remain in the `.mprlab/AGENTS.*` documents; this section focuses purely on day-to-day process.

### Authoritative References

- `AGENTS.md` + per-stack guides (`.mprlab/AGENTS.*.md`) for coding standards.
- `.mprlab/POLICY.md` for validation/confident-programming rules.
- `.mprlab/AGENTS.GIT.md` for Git/GitHub workflow.
- `.mprlab/AGENTS.DOCKER.md` for container expectations.
- `.mprlab/issues-md-format.md` for the canonical ISSUES.md entry format specification.
- `README.md` for product context.

### Workflow Overview

1. Use focused public-entrypoint checks for the changed contract. Follow `.mprlab/POLICY.md` for final validation after the last change.
2. Read `AGENTS.md` (plus relevant stack guides in `.mprlab/`) before touching code.
3. For backlog selection, review the backlog in `.mprlab/ISSUES.md`. Work sequentially through BugFixes, Improvements, Maintenance, then Features. Planning is reserved for future work. Do not implement Planning items.
4. For the active issue, read `.mprlab/PLANNING.md`. Make the execution plan that this contract specifies.
5. Implement the requested change, keeping to stack-specific standards. Limit edits to necessary files plus issue-document updates when required.
6. Follow the validation rules in `.mprlab/POLICY.md` for tests, linting, and formatting. Full CI is not a completion condition.
7. Report what changed and any blockers.

### Completion Gate (Non-negotiable)

1. Requested file/documentation changes are implemented.
2. Any required issue status/notes updates are made in `.mprlab/ISSUES.md`.
3. Blockers are reported clearly when present.
4. The applicable validation requirements in `.mprlab/POLICY.md` are satisfied.

### Testing & Tooling

- Use focused `Makefile` targets such as `make test` and `make lint` for local verification.
- Run stack-specific formatters only when the issue requires local validation output or explicit formatting changes.

### Git & Release Flow

- `master` is production. Work branches use taxonomy prefixes (`feature/`, `improvement/`, `bugfix/`, `maintenance/`, `blocked/`) outlined in `.mprlab/AGENTS.GIT.md`.
- Forbidden operations: `git push --force`, `git rebase`, `git cherry-pick`, history rewrites.

### Output Requirements

- Always follow AGENTS* rules; do not restate them in PRs.
- Begin every implementation with the execution plan that `.mprlab/PLANNING.md` specifies.
- Do not touch `AGENTS.md` during normal work; treat it as read-only guidance.
- `.mprlab/ISSUES.md` tracks issue status; mark items `[x]` with a concise resolution note once tests pass.
- Keep execution plans untracked. Remove an accidentally tracked plan through a forward-only change under `.mprlab/AGENTS.GIT.md`.
- Summaries at the end of each issue should list changed files.

### Pre-Finish Checklist

1. The execution plan for the active issue shows the final execution state.
2. `.mprlab/ISSUES.md` entry is marked `[x]` with the resolution note.
3. Requested implementation and documentation updates are complete.
4. Any blockers are documented with concrete failure context.
5. Provide a short summary plus next steps before moving to the next issue.

If any checklist item is incomplete, do not claim completion. Complete the missing step(s) first.

### Action Items Reminder

- Before planning, use the task-specific reading conditions in the MPR Lab Governance section.
- For product or integration changes, read the relevant product documents and runbooks.
  References: `README.md`.
- Keep one active issue in backlog order. Delegate bounded independent work within that issue under the shared Runtime rules.
- Add missing issues to `.mprlab/ISSUES.md` if you discover new work while investigating; plan and resolve them in order.

### Testing Philosophy

- Apply the [test pyramid](.mprlab/POLICY.md#test-pyramid).
- Cover business behavior and measure coverage with fast, deterministic unit tests in the routine development and CI lane.
- Write the integration tests that the [core policy](.mprlab/POLICY.md) requires. Select a separate end-to-end check when a critical user journey needs evidence.

## Tech Stack Guides

Stack-specific instructions live in `.mprlab/`. Apply the relevant guide alongside the shared policies above.

- Front-End (Browser ES Modules, vanilla JS): `.mprlab/AGENTS.FRONTEND.md`
- Backend (Go): `.mprlab/AGENTS.GO.md`
- Docker and containerization: `.mprlab/AGENTS.DOCKER.md`
- Git and version control workflow: `.mprlab/AGENTS.GIT.md`

## Issue Classification

Classify each issue by its requested outcome. Priority, urgency, affected code, and title words do not control the section.

Use this ordered test:

1. Use `BugFixes` only for an observed and reproducible violation of a current canonical contract.
2. Use `Features` for a new user or operator capability, public interface, resource kind, workflow, or product behavior.
3. Use `Improvements` for a one-time change to an existing capability, architecture, test system, or acceptance boundary.
4. Use `Maintenance` for repeatable upkeep under an unchanged solution contract. The same activity must remain valid for a future run.
5. Use `Planning` for analysis, a decision, or a plan that does not authorize implementation.

File each reproducible defect from an acceptance or migration issue as a separate BugFix issue. Split mixed outcomes across their correct sections.

Use priority and blocked state as separate attributes. Correct a misclassified unresolved issue before implementation. Preserve completed issue IDs as historical references.

## Resolved Issue Hygiene

Before archival, review each resolved non-recurring issue for durable product,
architecture, operator, security, testing, and skill consequences. Update each
affected source-of-truth document or skill before you move the issue.

Preserve the complete resolved entry and its identifier in the repository
archive. Keep unresolved, blocked, planning, and recurring issues in the active
tracker. Validate identifiers, dependencies, and duplicate IDs across both
files.

<!-- BEGIN MPRLAB-GOVERNANCE -->
## MPR Lab Governance

Root `AGENTS.md` is the agent entrypoint. Shared rules live under `.mprlab/`.

Read `.mprlab/POLICY.md` for every task.
Read the following files only when their condition applies.
Open each selected guide and read its full contents before acting. If the output is truncated, read the remaining chunks.
Follow required references at every depth, including Markdown links and named files in prose or tables. Apply the conditions in each document. A scoped reference selects the named section or record.
Resolve relative links from the document that contains them and explicit repository paths from the repository root. Reuse content already read in this context, including when a link leads back to it.
Before the dependent action, apply the requirements you found. If a required reference is unavailable, identify it and the affected action, and continue independent work.

- Before edits: `.mprlab/PLANNING.md`.
- Before editing repository technical prose: `.mprlab/AGENTS.DOCS.md` and `.mprlab/TERMINOLOGY.md`.
- For explicitly required ASD-STE100 compliance: `.mprlab/AGENTS.STE.md`.
- For application onboarding or user-interface behavior: `.mprlab/AGENTS.PRODUCT.md`.
- For deployment manifests, release, publication, deployment, or native preparation: `.mprlab/AGENTS.DEPLOYMENT.md`.
- For issue work: the selected issue and its dependencies in `.mprlab/ISSUES.md`.
- For tracker edits: `.mprlab/issues-md-format.md`.
- For Git operations: `.mprlab/AGENTS.GIT.md`.
- For HTTP or gRPC API changes: `.mprlab/AGENTS.API.md`.
- For Go changes: `.mprlab/AGENTS.GO.md`.
- For browser changes: `.mprlab/AGENTS.FRONTEND.md`.
- For container changes: `.mprlab/AGENTS.DOCKER.md`.

File permission modes are outside agent scope.
Never examine, validate, compare, require, change, or record a file permission mode.
Never use a file permission mode in acceptance, security, credential, execution, publication, deployment, or failure analysis.
The values `0600` and `7777` have no governance meaning.
This rule does not change service authorization or operation authority.

Always reference each issue by its ID, for example `B001` or `I027`.
Never use an `ISSUES.md` file path, line number, or `path:line` syntax as an issue reference.

Do not create `.mprlab/AGENTS.md`. Scoped guidance belongs in `.mprlab/AGENTS.*.md` files.
If guidance conflicts, obey `.mprlab/POLICY.md` first, then root `AGENTS.md`, then the applicable scoped guide.
<!-- END MPRLAB-GOVERNANCE -->
