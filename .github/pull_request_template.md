## What changed and why

<!-- One purpose per pull request. -->

## Checklist

- [ ] `go vet ./...`, `go test ./...`, `gofmt -l .` are clean (run in `backend/`)
- [ ] No secrets in the diff (placeholders only)
- [ ] No weakened security check
- [ ] If `.claude/`, `AGENTS.md`, `scripts/agent_guard.py`, workflows, `.zap/`, `keycloak/`, compose or Dockerfile changed: a human reviewed it
- [ ] Threat model updated if the attack surface changed (docs/THREAT_MODEL_PASTA.md)

## AI agent

- [ ] Written with an AI agent (say which one), or not
- [ ] I read every changed line myself
