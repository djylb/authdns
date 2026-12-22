# authdns

- Run `gofmt -l .` at the root. It must print nothing. In every module run
  `go vet ./...`, `go test -race -timeout=2m ./...`, `staticcheck -checks all ./...`
  and `golangci-lint run --allow-parallel-runners ./...` (v2.15.0).
  CI checks Linux, macOS and Windows, with nested modules in a workspace.
- Prefer the standard library. Keep optional integrations in their own
  modules. The root module must never import a nested module. Keep local
  replacements in an untracked workspace, never in published module files.
- Treat protocol inputs as untrusted. Bound reads, parsing and resource use.
  Reject ambiguous messages before applying changes.
- Never call user callbacks while holding a lock. Tests must release sockets,
  stop workers and timers, and close stores before returning.
- `world` in `dnssec/world_test.go` is the reference for `dnssec.State`. It
  simulates only servers, parent, caches and validators, and must read nothing
  of a State but `Step`. A fault of the state machine first becomes a case
  that fails there. Keep tests that inspect internals in the white-box
  fixture. Only world is the reference.
- Keep one `AppliedAt` per publication. Record evidence separately from the
  pure wait decision. Derive DNSKEY, data and DS deadlines in
  `cacheDeadlines`, including those used by Drop and Exposure. Keep a single
  JSON format and decoder.
- Sweep 100,000 world histories before a release. Run
  `DNSSEC_MODEL_START=0 DNSSEC_MODEL_SEEDS=20000 go test -count=1 -timeout=18m -run '^TestWorldHistories$' ./dnssec`
  with starts 0, 20000, 40000, 60000 and 80000. A failing subtest names
  the absolute seed.
- Write short imperative commit subjects in English. Never commit hostnames,
  IP addresses or credentials.

## Local development

Nested modules pin a published version of the root module. To build them
against this checkout, create an untracked workspace once:

```sh
go work init . ./benchcmp ./cmd/authdnsd ./dnstap ./management ./pkcs11 ./prometheus ./sqlite
```

Run checks from each module directory. The root `./...` pattern stops at
nested modules. Keep `go.work` and `go.work.sum` local. After pushing a root
change that a nested module needs, update its pinned version.
