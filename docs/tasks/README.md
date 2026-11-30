# Task briefs

Each file here is the brief for one task from the v1.0 task list in `../PLAN.md`. One brief = one coding session.

## Starting a session

Open Claude Code (or OpenCode) at the repository root and start with:

```
Read AGENTS.md, then docs/tasks/<task file>. Implement that task only.
Finish with `make check` passing and a session summary as AGENTS.md describes.
```

### Plan approval

- **Foundation tasks (T0.x):** the agent proceeds without waiting for a go-ahead.
- **Security-sensitive tasks:** any task touching `vault`, `auth`, `rbac`, `audit`, `bmc/proxy`, `bmc/session` or `tlslegacy` starts with the agent listing the files it plans to create or change and its approach, then waiting for the maintainer's go-ahead before writing code.
- **All other tasks:** the agent lists its plan and waits for a go-ahead, unless the maintainer says otherwise for that session.

When the task is merged, tick it in `docs/PLAN.md` in the same pull request.

## Writing the next brief

A brief has five parts: goal, scope (what to build), out of scope (what not to touch), acceptance criteria (how we know it is done), and notes (decisions and pitfalls). Keep it to one screen; if it grows past that, the task is too big and should be split.
