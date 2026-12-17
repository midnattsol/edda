# `edda-go-plugin` (Example 6 — Go Stdlib v1.0 & v1.1 Cross-Host Plugin)

Minimal external Edda plugin written exclusively with the Go standard library (zero third-party Go dependencies), demonstrating `edda-plugin-rpc/1` v1.0 & v1.1 bidirectional JSON-RPC 2.0 over stdio NDJSON with host capability negotiation.

## Capabilities Demonstrated

- `initialize` -> `initialized` protocol handshake supporting both `"1.0"` and `"1.1"` (`host_app_id`, `host_capabilities`)
- `1 MiB` bounded NDJSON frame reader (`readNDJSONLineBounded`)
- Cross-host inspection: queries `context/get_host_snapshot` on `"1.1"` hosts (`workspace`, `agent`, `process`) and `context.get_snapshot` on `"1.0"` / `tab`-capable hosts
- Concurrent host RPC requests (`context/get_host_snapshot`, `context.get_snapshot`, `ui.notify`) inside `command.execute`
- Event subscription handling (`event.emit` for `tab.protection_changed` & `execution.coverage_changed`)
- `$/cancelRequest` and graceful `shutdown`
- Diagnostic logging strictly on `stderr`

## Build & Test

```sh
cd examples/go-plugin
gofmt -l .
go vet ./...
go test ./...
mkdir -p bin
go build -o bin/go-plugin .
```

Validate and install locally:

```sh
edda plugins validate examples/go-plugin
```

Or copy `examples/go-plugin` (with `bin/go-plugin` built) into `~/.config/edda/plugins/com.example.edda-go-plugin/` (or install via **Settings → Plugins → Install local**).
