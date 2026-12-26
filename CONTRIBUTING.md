# Contributing to go-microvm

## Prerequisites

- **Go 1.26+**
- **[Task](https://taskfile.dev/)** -- `go install github.com/go-task/task/v3/cmd/task@latest`
- **golangci-lint** -- `go install github.com/golangci/golangci-lint/cmd/golangci-lint@latest`
- **goimports** -- `go install golang.org/x/tools/cmd/goimports@latest`

For CGO builds (runner binary), you also need libkrun headers:

| Platform | Install |
|----------|---------|
| Fedora | `sudo dnf install libkrun-devel` |
| macOS | `brew tap slp/krun && brew trust slp/krun && brew install libkrun libkrunfw` |
| Any Linux | `task build-runner` (uses builder container, no system libkrun needed) |

## Development Workflow

```bash
# 1. Make your changes

# 2. Format and lint
task fmt
task lint

# 3. Run tests
task test-nocgo          # Pure Go packages (no libkrun needed)
task test                # All packages (requires libkrun-devel)

# 4. Build the runner (pick one)
task build-dev           # Linux with system libkrun-devel
task build-dev-darwin    # macOS with Homebrew libkrun (auto-signs)
task build-runner        # Linux via builder container (no system deps)
```

`task verify` runs fmt, lint, and test in sequence as a pre-push check.

## Task Reference

Run `task --list` for the full list. Key tasks for development:

| Task | What it does |
|------|-------------|
| `task test` | Run all tests with race detector |
| `task test-nocgo` | Run tests excluding CGO packages |
| `task lint` | Run golangci-lint |
| `task fmt` | go fmt + goimports |
| `task verify` | fmt + lint + test (pre-push check) |
| `task build-dev` | Build runner binary (Linux, requires libkrun-devel) |
| `task build-dev-darwin` | Build runner binary (macOS, requires Homebrew libkrun) |
| `task build-runner` | Build runner via builder container (no system deps) |
| `task build-nocgo` | Verify pure Go packages compile |
| `task clean` | Remove bin/, dist/, and coverage files |

## Code Conventions

- **SPDX headers** on every `.go` and `.yaml` file
- **`log/slog`** for logging (no `fmt.Println` or `log.Printf`)
- **Error wrapping**: `fmt.Errorf("context: %w", err)`
- **Table-driven tests** with testify
- **Functional options**: follow the `With*` pattern in `options.go`
- **CGO boundary**: only `krun/` and `runner/cmd/go-microvm-runner/` use CGO.
  Never import `krun` from other packages.

## Developer Certificate of Origin (DCO)

All commits must include a `Signed-off-by` trailer certifying that you agree to
the [Developer Certificate of Origin (DCO) 1.1](https://developercertificate.org/)
and have the right to submit the code under this project's open source license.

### Signing off commits

Add the `-s` (or `--signoff`) flag when committing:

```sh
git commit -s -m "feat: add example"
```

Git appends a trailer using your configured `user.name` and `user.email`:

```text
Signed-off-by: Jane Doe <jane@example.org>
```

GitHub private `users.noreply.github.com` addresses are accepted as long as the
name and email in `Signed-off-by` match the commit author or committer. Commits
made through the GitHub web UI are signed off automatically.

### Fixing commits that failed the DCO check

If you forgot `-s` on your most recent commit:

```sh
git commit --amend --no-edit --signoff
git push --force-with-lease
```

If multiple commits on your branch are missing a sign-off (replace `N` with the
number of commits on your branch):

```sh
git rebase --signoff HEAD~N
git push --force-with-lease
```

## Commit Guidelines

- Imperative mood, capitalized, no trailing period
- Limit subject line to 50 characters
- Stage specific files only (never `git add -A`)

## CI

CI runs automatically on push and PR. See [docs/CI.md](docs/CI.md) for
details on the pipeline structure and the builder image dependency chain.

The key thing to know: most CI jobs run pure Go tests and lint. The Linux
CGO build depends on a pre-built builder container image. If you're only
changing pure Go code, all jobs should pass without any special setup.
