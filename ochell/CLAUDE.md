# CLAUDE.md

ochell's design, configuration and behaviour are documented in `README.md`. Read [How ochell is meant to be run](README.md#how-ochell-is-meant-to-be-run) before proposing a feature.

## Design principles

- **ochell is an employee.** The environment it runs in, and the accounts, access, licences and software it is given, set its security boundary, as a company does for a person. Billing belongs to whoever deploys it. Test every proposed feature against: would you ask an employee to do this for themselves?
- **The agent runs with ochell's access.** It inherits ochell's whole environment, and there is one launcher. Don't propose isolating the agent from ochell: no separate agent user or systemd launcher, no per-tier grants (`mcp_config`, `env`), no ticket tools or credential narrowing as a security measure, no container per run.
- **ochell routes, records and reports work.** It does not manage money or processes beyond a single run: no budgets, spend limits or cost and token recording, and no command that finds, kills and resumes every running agent. The pause per tier and the throttles stay.
- **Plan approval is the `/approve` command** on the first line of a reply. Never approve through a state change, a label or a message read as consent.

The features above were removed in the milestone "Phase 4: trim to the employee principle" (PRs #68 to #75). Don't reintroduce them. The config decoder rejects unknown keys, so a removed setting fails at start.

## Verification

From `ochell/`:

```bash
make test        # go vet ./... and go test -race ./...
```
