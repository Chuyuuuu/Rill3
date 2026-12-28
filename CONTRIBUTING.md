# Contributing to Rill/4

Target `main` for Rill/4. The previous Rill/3 code is on `legacy`. Keep the repository and Go module path `github.com/Chuyuuuu/Rill3` intact. Document wire changes in both the [English](docs/en/protocol.md) and [Chinese](docs/zh-CN/protocol.md) protocol guides.

## Commit Message Convention

Use [Conventional Commits 1.0.0](https://www.conventionalcommits.org/) for contributions following the initial `init` snapshot.

```text
<type>[optional scope]: <description>

[optional body]

[optional footer(s)]
```

### Allowed Types

| Type | Usage |
| :--- | :--- |
| `feat` | A new feature or user-visible capability |
| `fix` | A bug fix |
| `perf` | A performance or throughput optimization |
| `refactor` | Code restructuring without behavior changes |
| `docs` | Documentation-only changes |
| `test` | Adding or updating tests and benchmarks |
| `build` | Build system, packaging, or dependency updates |
| `ci` | CI/CD workflow configuration |
| `chore` | Maintenance tasks that do not modify `cmd/` or `internal/` |

### Examples

```text
feat(client): expose per-lane traffic counters
fix(cc): prevent MTU overshoot on verified path limits
perf(ack): reuse range buffers when parsing path feedback
docs(benchmarks): add dual-stack public network comparison tables
```

Use `!` after the type/scope (or a `BREAKING CHANGE:` footer) when introducing breaking wire or CLI changes.

## Before Submitting a Pull Request

Run static analysis and race-enabled tests across the entire module on a host with the native Gio dependencies installed. For a Linux cross-check without CGO, use the TTY build tag. The native commands cover the graphical client and its rendering tests.

```sh
go vet ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go vet -tags ttyonly ./...
go test -race -count=1 ./...
```

Keep commits atomic and focused on a single logical change. For transport comparisons, record the revision, endpoint options, active paths, workload, transferred bytes and CPU time on each side. The [Rill/4 UDP-only configuration](docs/en/getting-started.md) requires `-no-racing` on both endpoints and `-tcp-rail off` on the client. Report retransmission counters separately from measured packet loss.

## Release Asset Naming

For future release packaging, asset names and checks, see [Release Asset Naming & Publishing Standard](docs/en/release-standard.md) ([中文版](docs/zh-CN/release-standard.md)).

## License

By contributing to Rill/4, you agree that your contributions will be licensed under the [GNU General Public License v3.0](LICENSE).
