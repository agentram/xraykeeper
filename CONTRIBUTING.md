# Contributing

The [GitHub workflow](docs/github-workflow.md) describes Issues, pull requests and reviews. The [development guide](DEVELOPMENT.md) explains the architecture and the code layout. The project site has [its own repository](https://github.com/agentram/xraykeeper-site).

## Before you open a PR

- use Discussions for questions and design exploration
- use Issues for confirmed bugs and concrete feature requests
- report vulnerabilities through private vulnerability reporting, not public issues

## Local setup

```bash
go build -o xraykeeper ./cmd/xraykeeper
go test ./...
golangci-lint run --timeout=5m
```

## Private data and generated artifacts

Do not commit:

- addresses of real servers
- `.env`
- Telegram tokens, SSH keys, vault passwords, or private keys
- generated binaries, PDFs, SARIF reports, coverage files, or local databases
- real customer or user data

Generate the client guide PDF locally only when you need it for Telegram `/guide` deployment:

```bash
make docs-pdf
```

## Pull request expectations

- keep changes scoped and explain operator impact
- add or update tests when behavior changes
- update docs for public interfaces, workflows, or operational procedures
- preserve backward compatibility unless a breaking change is intentional and documented
