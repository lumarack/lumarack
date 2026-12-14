@AGENTS.md

## Model selection (Claude Code)

Choose who implements each task; do not ask the maintainer to switch models.

- Security-sensitive paths: `internal/core/{vault,auth,rbac,audit,sshx,importexport,credential,fleet,telnetx,redfish}`, `internal/{bmc,api,vmedia,desktop}` and `internal/store/migrations`. Implement changes to these yourself, in the main session.
- Everything else with an approved plan: delegate to the `implementer` subagent, passing the task ID, the plan and the files involved.
- When in doubt, treat the work as security-sensitive.
- Planning, review of the implementer's result and the final summary stay in the main session.
