## Summary
Brief description of what this PR changes and why.

## Security & Architecture Checklist
- [ ] Layered boundaries preserved (`domain/`, `storage/`, `core/`, `api/`, `config/`)
- [ ] Both `migrations/sqlite/` and `migrations/postgres/` updated (if schema changed)
- [ ] No update/delete paths introduced for `audit_logs`
- [ ] Unit and/or integration tests added
- [ ] `RUSTFLAGS="-D warnings" cargo test` and `cargo clippy` pass with zero warnings
