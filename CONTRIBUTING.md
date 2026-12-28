# Contributing to Rill/3

Thank you for your interest in contributing to **Rill/3**.

## Commit Message Convention

This repository enforces **[Conventional Commits 1.0.0](https://www.conventionalcommits.org/)**:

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
feat(reality): support concurrent UDP and REALITY TCP rail aggregation
fix(cc): prevent MTU overshoot on verified path limits
perf(fec): vectorize 4-way GF(2^8) multiply-add with AVX2
docs(benchmarks): add dual-stack public network comparison tables
```

Use `!` after the type/scope (or a `BREAKING CHANGE:` footer) when introducing breaking wire or CLI changes.

## Before Submitting a Pull Request

Run static analysis and race-enabled tests across the entire module:

```sh
go vet ./...
GOOS=linux GOARCH=amd64 go vet ./...
go test -race -count=1 ./...
```

Keep commits atomic and focused on a single logical change.

## Release Asset Naming

For release packaging, binary/installer naming conventions (effective starting from the next release after `v1.1.0-alpha`), and pre-release checks, see [Release Asset Naming & Publishing Standard](docs/en/release-standard.md) ([中文版](docs/zh-CN/release-standard.md)).

## License

By contributing to Rill/3, you agree that your contributions will be licensed under the [GNU General Public License v3.0](LICENSE).
