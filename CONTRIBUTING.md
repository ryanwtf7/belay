# Contributing to Belay

Thanks for taking the time to contribute. This document describes the expected
workflow and the project's non-negotiable constraints.

## Before you start

- Open an issue for non-trivial changes so the design can be agreed before code
  is written.
- By participating you agree to the [Code of Conduct](CODE_OF_CONDUCT.md).
- Security issues must follow [SECURITY.md](SECURITY.md), not the public issue
  tracker.
- Keep pull requests focused. One concern per pull request is easier to review
  and easier to revert.

## Development setup

Requirements:

- Stable Rust 1.85 or newer
- Linux for the integration tests and systemd unit checks
- `cargo`, `rustfmt`, and `clippy` (installed by `rust-toolchain.toml`)

```bash
git clone https://github.com/ryanwtf7/belay.git
cd belay

cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Run the MCP server locally against a prepared config.
cargo run -p belay-mcp -- --config /etc/belay/belay.toml
```

`cargo test --workspace` runs unit tests and the end-to-end OAuth/MCP flow in
`mcp/tests/oauth_flow.rs`. The integration test starts a real HTTP server on an
ephemeral port and performs discovery, registration, TOTP login, PKCE exchange,
refresh rotation, and an authenticated `ping` call.

## Workspace layout

| Directory | Purpose |
| --- | --- |
| `proto/` | Shared scopes, envelopes, and error codes; no I/O |
| `core/` | Configuration, store, sessions, jobs, and policy |
| `auth/` | OAuth 2.1, PKCE, TOTP, Argon2, JWT, auth store |
| `mcp/` | MCP HTTP server, tools, resources, prompts |
| `belayd/` | Daemon binary |
| `root/` | Privileged helper binary |
| `belayctl/` | Administration CLI |

## Code standards

- Rust edition 2021, stable toolchain.
- `#![forbid(unsafe_code)]` everywhere. If a dependency requires a libc call,
  isolate it in one commented module and discuss it in the pull request first.
- No `unwrap()`, `expect()`, `panic!`, or `todo!()` outside tests. Return typed
  errors.
- Libraries use `thiserror`; binaries may use `anyhow` at the top level.
- Document public APIs with rustdoc.
- Use structured `tracing` fields, not string interpolation, for logs.
- Keep changes consistent with the surrounding modules. New abstractions need a
  demonstrated use, not a future one.
- Every tool result uses the `{ok, data, error, untrusted}` envelope. Machine
  output is marked untrusted; secret redaction is applied before any tool that
  returns logs or file contents ships.
- New tools must be documented in the [tool catalog](https://ryanwtf7.github.io/belay/reference/tools/) with scope,
  arguments, and the shape of `data`.

## Tests

- New non-trivial logic needs a unit test: branches, parsing, policy decisions,
  cursor math, and state transitions.
- Security-sensitive code needs negative tests. Examples: expired token,
  replayed TOTP step, reused authorization code, wrong audience, symlink escape,
  denied command.
- Tools that touch the filesystem or execute processes need an integration test
  that proves the guard, not only the happy path.
- Integration tests must not depend on the host's real configuration, secrets,
  ports, or network. Use temporary directories and ephemeral ports.

## Commit messages

Use Conventional Commits:

```
feat(mcp): add job_status tool
fix(auth): reject replayed TOTP steps
docs(security): document Access scoping
refactor(core): split policy evaluation from command parsing
test(proto): cover scope hierarchy
```

Write the subject in the imperative mood, 72 characters or fewer. Explain why in
the body when the change is not obvious. Reference issues with `Fixes #123`.
Do not add generated-by footers or tool attribution.

## Pull requests

Before opening a pull request:

- [ ] `cargo fmt --all --check` passes
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes
- [ ] `cargo test --workspace` passes
- [ ] New behavior is covered by tests
- [ ] Public APIs and tools are documented
- [ ] Documentation in `docs/` and `config/` examples are updated when behavior changes
- [ ] The change does not weaken a security invariant from [SECURITY.md](SECURITY.md)
- [ ] `CHANGELOG.md` has an entry under `Unreleased` for user-visible changes

Use the pull request template. Reviewers may ask for a smaller diff, a test, or
a threat-model update before merging.

## Security-sensitive changes

Changes to authentication, token validation, the login page, the path guard,
command policy, approvals, audit chain, or `belay-root` require:

- A written threat considered, not just a passing test
- Negative tests for the failure mode
- An update to the [threat model](https://ryanwtf7.github.io/belay/security/threat-model/) when the control or
  the accepted risk changes
- Review from a maintainer before merge

Do not relax a security invariant to make a feature easier to implement.

## Licensing

Belay is licensed under the Apache License 2.0. By submitting a contribution
you agree that it may be distributed under those terms. No separate CLA is
required.
