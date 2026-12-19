<!-- A pull request's description opens with its text, not a heading. -->
<!-- markdownlint-disable-file MD041 -->
<!--
What this changes, and why. Link the issue or discussion it comes from: "Fixes #123".
CONTRIBUTING.md says how to build, test and write the commits.
-->

- [ ] Every commit is signed off (`git commit -s`), as CONTRIBUTING.md asks.
- [ ] Tests show the change: a bug fix comes with the test that failed before it.
- [ ] A change to README.md updates README.ru.md, README.zh-CN.md and README.es.md, or the commit names the ones it
      leaves behind.
- [ ] `cargo test` and `cargo clippy --all-targets -- -D warnings` pass.
