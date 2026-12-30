# Contributing

## Branch naming — required rule

Every branch created for work in this repository and pushed to `origin` must
use a **short, descriptive** name that says what the work is about. This is
checked every time a branch is created and again before it is pushed.

### Format

```text
<type>/<short-descriptive-slug>
```

- `<type>` is one of: `fix`, `feat`, `docs`, `chore`, `test`, `refactor`,
  `hotfix`.
- `<slug>` is lowercase `kebab-case` (letters, digits, hyphens only),
  preferably 2–4 words, naming the outcome or area — for example
  `fix/manual-hold-import`, `feat/audit-events`, `docs/branch-names`.
- `main` is the only permanent branch. All other branches are short-lived
  topic branches created from `main` and deleted after merging.

### No tool or session names

A branch name must have **no connection to Arena or to any LLM/AI/agent
tool**. In particular, it must not contain:

- a tool or platform prefix such as `arena/`, `agent/`, `llm/`, or `ai/`;
- a session identifier — hash, UUID, random suffix, or generated workspace
  name; or
- a model or tool name.

If a tool automatically creates a branch with such a name, rename it to a
short descriptive name **before pushing it as a topic branch** to this
repository. Do not push the tool/session name and rename later.

Vague names are also not allowed: no `wip`, `temp`, `test`, `fix-stuff`,
`new-branch`, personal names, or dates.

### Examples

| ✅ Good | ❌ Not allowed |
| :--- | :--- |
| `fix/otp-proof-token` | `arena/971cf432-dnsc-eclearance-hub` |
| `fix/scheduler-migrations` | `agent-session-a1b2c3` |
| `feat/clearance-audit-events` | `llm-fix-stuff` |
| `docs/branch-names` | `wip` / `temp123` |

### Rename before pushing

```bash
# Created locally with a non-compliant name? Rename it first:
git branch -m <type>/<short-descriptive-slug>

# Verify, then push:
git branch --show-current
git push -u origin HEAD
```

If a non-compliant branch was already pushed, create the compliant name,
push it, update any open pull request to the new branch, then delete the old
remote branch (`git push origin --delete <old-name>`). Never force-push or
rename `main`.
