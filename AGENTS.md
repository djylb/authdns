# authdns

- Run `gofmt -l .` at the root. It must print nothing. In every module run
  `go vet ./...`, `go test -race -timeout=2m ./...`, `staticcheck -checks all ./...`
  and `golangci-lint run --allow-parallel-runners ./...` (v2.15.0).
  CI checks Linux, macOS and Windows with `GOWORK=off`.
- Prefer the standard library. Keep optional integrations in their own
  modules. The root module must never import a nested module. Keep local
  replacements in an untracked workspace, never in published module files.
- Treat protocol inputs as untrusted. Bound reads, parsing and resource use.
  Reject ambiguous messages before applying changes.
- Never call user callbacks while holding a lock. Tests must release sockets,
  stop workers and timers, and close stores before returning.
- Write short imperative commit subjects in English. Never commit hostnames,
  IP addresses or credentials.

## Local development

From a fresh checkout with the standard Go environment, run the following once.
The version-specific replacements allow all modules to build together before
their dependencies are published.

```sh
go work init . ./benchcmp ./cmd/authdnsd ./dnstap ./management ./pkcs11 ./prometheus ./sqlite
base=github.com/djylb/authdns
v=v0.0.0-00010101000000-000000000000
go work edit -replace="$base@$v=." -replace="$base/management@$v=./management" -replace="$base/sqlite@$v=./sqlite"
```

Run checks from each module directory. The root `./...` pattern stops at
nested modules. Keep `go.work` and `go.work.sum` local.
