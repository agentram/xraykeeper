# GitHub workflow

These rules apply to all XrayKeeper repositories: Core, Desk, and XrayKeeper Tunnel for Android and iOS. Write Issues, pull requests and reviews in English.

## Start with an Issue

Describe the problem, the expected result and how to check it. A small example with made-up data helps. Report security problems [privately](../SECURITY.md), not in an Issue.

Use Discussions for questions and early ideas. When an Issue is shared by several repositories, open it where the result is visible to the user and link it from the others.

## Open a pull request

- Link the Issue: `Closes #55` when the change completes it, `Refs #55` or `Refs owner/repository#55` when it does not.
- Say what changed, why, and who is affected. Add a screenshot or a short example when it helps.
- List the checks you ran, where you ran them and the result. Local tests, CI, an emulator and a real device are different evidence. Say what you did not check.
- For a release, keep `VERSION`, the version in the README and the first numbered entry of `CHANGELOG.md` the same. Each repository describes its own release steps.

## Review

- Put comments on the lines they are about, and finish with a verdict.
- Answer with the fix or the decision before you resolve a thread. Leave a thread open while it needs evidence.

## Keep private data out

Use made-up names, addresses and keys in Issues, pull requests, tests and screenshots. Look through logs, packages and images before you attach them.

## Checks on GitHub

| Repository | Workflow | When | What it is for | Minutes |
|---|---|---|---|---|
| Core | CI | pull request | format, vet, lint, all tests, coverage | 11 |
| | Security | pull request, `main`, weekly | secrets, Go vulnerabilities, Trivy | 1 |
| | Release Files | pull request that changes the packages | builds the archives and tries them on every system | 14 |
| | Release Candidate | label `release-candidate` | Docker tests of the final files | 4 |
| | Release | new `VERSION` on `main` | publishes; reuses the two checks above when the files are the same | 20 |
| | Pages | release, by hand | builds and publishes the website | 1 |
| | Version Updates | weekly | compares the pinned versions, updates one Issue | 1 |
| Desk | Quality, Security | pull request | tests, secrets, Trivy | 2 |
| | Desk packages | label `ci:full`, changed pins on `main`, by hand | packages for Linux and Windows | 11 |
| | Release | by hand | four packages in a draft | 19 |
| Android | Quality, Security | pull request | metadata, secrets, Trivy | 1 |
| | Android | pull request that is ready, changed pins on `main` | APKs, journeys in an emulator | 18 |
| | Sign release | by hand | signed APKs | |
| iOS | Quality, Security, iOS | pull request, by hand | metadata, secrets, Trivy, build | |
| Website | Site | pull request | facts, translations, browser tests | 6 |
| Core, Desk, Android | Caches | daily | deletes caches that nobody uses | 1 |

The minutes are the average of the successful runs in December 2026. The versions of tools stand in Core: `python3 scripts/versions.py check` compares them, and `.github/actions/trivy` installs Trivy for all repositories. Dependabot updates the actions. Files of a run stay 1 to 7 days, the notes that a release reuses 30 days.
