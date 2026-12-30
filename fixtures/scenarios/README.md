# Scenarios

Add a folder here to report or lock a bug:

```text
fixtures/scenarios/<name>/
  base/   # normal Cargo workspace
  edit/   # files to copy over base/
```

Run `cargo test -p carnage --test scenarios` to verify `carnage` matches `cargo` on every scenario.
