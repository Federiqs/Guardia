# Contributing

Thank you for helping. Reports of false alarms and of texts that are hard to
understand are as valuable as code.

## Ground rules

- **Defensive only.** No exploits and no offensive tools, not even as tests.
- **The user decides.** Every change needs a preview and an explicit yes. No
  "fix all", no `--yes`.
- **Closed list of actions.** A new kind of change is a new variant of `Action`,
  with its checks, its undo and tests for both. Never run a shell and never build
  a command from a path.
- **Unknown is an answer.** If something cannot be determined, report it as
  unknown.
- **No administrator rights, no network.** Forbidden dependencies are listed in
  `deny.toml`.
- **No real data.** Tests use made-up content in temporary folders. Never include
  real paths, names, keys or output from someone's computer.

## Adding a rule

1. Write the decision as a pure function, so it can be tested without a real Mac setup.
2. Add tests that must trigger and tests that must not. For the output of system
   tools, include unexpected output.
3. Write the texts in Italian and English in `text.rs`: what it is, why it may be
   normal, what to do. Calm and concrete, no jargon.
4. Choose the lowest severity that is honest.
5. Add `docs/rules/<rule-id>.md`, including its limits.

## Before opening a pull request

```
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Tests never change the real Mac: they use temporary folders. Some read the status of
system settings. To see what the window looks like at each step, set
`GUARDIA_SCREENSHOTS` to an existing folder while running the tests. The pictures in
`docs/images` show invented data and are drawn with:

```
cargo test -p guardia-gui -- --ignored documentation_pictures
```

By contributing you agree that your work is released under the MIT license.
