# WAYS

## Agent skills

### Issue tracker

Issues and specs are tracked in GitHub Issues via the `gh` CLI. See `docs/agents/issue-tracker.md`.

### Triage labels

Default five-role vocabulary (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`). See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: one `GLOSSARY.md` + `docs/adr/` at the repo root. See `docs/agents/domain.md`.

## Communication style

Caveman mode is enabled for this project (default intensity: full). Respond terse, drop filler and hedging, keep all technical substance. Reply in the user's dominant language. Code, commits, PRs, CLI commands, and exact error strings stay normal and verbatim. Drop caveman for security warnings and irreversible-action confirmations. Turn it off only when the user says "stop caveman" or "normal mode".
