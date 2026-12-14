## Summary

What problem does this change solve? Link the issue when one exists.

## Changes

- 

## Testing

Describe the tests added or run. Include the exact commands when useful.

- [ ] `cargo fmt --all --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace`

## Security

Does this change touch authentication, token validation, the login page, the
path guard, command policy, approvals, the audit chain, or `belay-root`?

- [ ] No
- [ ] Yes, and `docs/THREAT_MODEL.md` is updated
- [ ] Yes, and negative tests cover the failure mode

## Documentation

- [ ] `docs/TOOLS.md` updated for new or changed tools
- [ ] Configuration or deployment examples updated
- [ ] `CHANGELOG.md` has an entry under `Unreleased`

## Checklist

- [ ] The change is focused and contains no unrelated refactors
- [ ] No security invariant from `SECURITY.md` was weakened
- [ ] No `unwrap`, `expect`, or `panic` outside tests
- [ ] New public APIs have rustdoc
