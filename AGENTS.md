# Guide for agents working on pathweb

Read this before editing. The repository is a single Rust crate (`src/lib.rs`) plus an embedded dashboard (`web/`). There is no Node toolchain and there should not be one unless a change truly cannot be made as static files.

## Layout

| Path | What belongs there |
| --- | --- |
| `src/model.rs` | Types that cross modules: `RawTrace`, `Protocol`, query DTOs. No I/O. |
| `src/graph.rs` | Pure planning of hop identities and fingerprints. No SQLite, no clock. |
| `src/stats.rs` | Pure aggregates. Buckets and p90 live here, not in SQL. |
| `src/probe/packet.rs` | Build probes and parse replies. Unit-tested with synthetic packets. |
| `src/probe/linux.rs` | Raw sockets. Linux only. |
| `src/probe/mock.rs` | Deterministic fabric for tests and `pathweb demo`. |
| `src/store.rs` | The only module that speaks SQL. |
| `src/events.rs` | `PathEvent` and `Subscriber`. |
| `src/enrich.rs` | `Enricher`. Blocking is allowed; callers use `spawn_blocking`. |
| `src/sched.rs` | The interval loop. |
| `src/web.rs`, `web/` | HTTP and the page. `web/` is compiled into the binary. |
| `sql/` | Schema. Bump `PRAGMA user_version` when you add a file. |
| `ARCHITECTURE.md` | Why. Update it when the model or the probe identity rules change. |

`main.rs` only calls `cli::run`. Put logic in the library so tests can reach it.

## Conventions

- Doc comments explain why a rule exists (flow identity, placeholder keys, why edge RTT is not a subtraction). Do not restate the signature.
- Library code returns `error::Result` or `ProbeError`. Do not `unwrap` on I/O. A poisoned mutex uses `into_inner` — a panic inside a holder should not take the process down a second time.
- Timestamps are unix milliseconds (`model::now_ms`). Store RTT as microseconds.
- Addresses go through `model::canon` before they are stored or compared, so an IPv4-mapped IPv6 address does not fork the graph.
- `cargo fmt` and `cargo clippy --all-targets -- -D warnings` are the bar. CI runs both, then `cargo test --all-targets`.
- Rust 1.85 or newer. Do not raise the `rust-version` field casually; CI uses stable.

## How to test

```bash
cargo test --all-targets
```

Tests must not need `CAP_NET_RAW`, a network, or a live DNS server. The live engine is exercised by parsing packets you build yourself (`probe/packet.rs`). Merge behavior is exercised by feeding `RawTrace`s to `SqliteStore::ingest` and reading `graph()`.

When you change placeholder rules, extend `graph::tests` first (pure), then a store test that checks the rows actually move. When you change the JSON the page reads, extend `web::tests` — it calls the axum router in-process.

`pathweb demo` is the UI fixture. After a UI change, run it and click a node, an edge, a target filter, and the IPv4/IPv6 filter. A screenshot of the empty shell is not a test.

Temporary databases belong in the system temp dir and must be removed at the end of the test. The `*.db` gitignore is not a reason to leave files in the repo root.

## Extending collectors (enrichment)

Implement `enrich::Enricher`. Return `None` fields for anything you do not know; do not invent empty strings (a `Some("")` blocks a later enricher in a `Chain`). Register the implementation in `enrich::from_config` or construct a `Chain` in `cli::run_service`.

The store method is `apply_enrichment`. It only fills gaps and, when a PTR arrives, replaces the label. It does not create nodes. If your source is a file, follow `PrefixTable`: load it once, look it up in memory, and fail open when the file is missing so probes still run.

Do not call DNS or open a database on the probe thread without `spawn_blocking`. The scheduler already wraps the configured enricher that way and caches results for the process lifetime.

## Extending notifiers

Implement `events::Subscriber` and `bus.subscribe` it next to `LogSubscriber` in `cli::run_service`. Publish happens after `ingest` commits. Do not take the store lock and then publish, and do not publish from inside a subscriber back into `ingest` on the same thread.

Add a variant to `PathEvent` only when a notifier would want to match on it. Keep a human `summary` string; the dashboard prints that and does not switch on every kind. Serde's tag is `kind` in snake_case. Old rows in the `events` table are schemaless JSON, so a new variant does not need a SQL migration. Removing or renaming a variant breaks the ticker's ability to show old rows only if the page starts parsing kinds; today it only reads `summary`.

Events worth emitting already: `PathDiscovered`, `PathChanged`, `PlaceholderResolved`, `NewEdge`, `LatencySpike`, `ProbeCompleted`, `ProbeFailed`. A "hop down" notifier is a subscriber that remembers the last time a node responded and reacts to a run of losses. Do not bury that policy in the prober.

## Extending probes

The live engine is `probe/linux.rs`. It must keep the flow fields in `probe/mod.rs` constant across TTLs. If you add a protocol or change which field is the nonce:

1. Update the table in `README.md` and the module docs on `probe`.
2. Round-trip it in `packet.rs`: build a probe, wrap it in a minimal ICMP quotation (8 bytes of transport, not a full packet), parse it, and assert the `MatchKey` matches. A parser that only works when the router quotes the whole packet will mis-associate hops on the real internet.
3. Leave `MockProber` able to emit the same `RawTrace` shape. Tests and the demo depend on it.

`spawn` returns a `ProberGuard`. Dropping the guard aborts the socket task. Clone `RealProber` (the command channel) for the scheduler and keep the guard alive for the process.

Non-Linux builds use `probe/unsupported.rs` and return an error from `spawn`. Do not `cfg` out the mock or the HTTP server.

## Storage migrations

Add `sql/002_something.sql`. In `store::migrate`, run it when `user_version < 2` and then set `user_version = 2`. Do not edit `001_init.sql` after it has shipped; databases in the wild already applied it. Prefer additive changes. If you rename a node identity (`placeholder_key` or the `ip|` fingerprint prefix), old path fingerprints will look like route changes — call that out in `ARCHITECTURE.md` and, if you can, rewrite them in the migration.

`ingest` is one transaction. Keep it that way. A partial merge (edges moved, path hops not) corrupts the web in a way the UI cannot explain.

## Dashboard

`web/index.html`, `web/style.css`, and `web/app.js` are the whole frontend. Cytoscape is vendored at `web/vendor/cytoscape.min.js`. Do not point the page at a CDN. After editing `web/`, rebuild; the files are embedded at compile time via `include_dir`.

Color is data, not decoration. Keep the viridis stops and the separate grey treatment for unknown hops. Do not encode loss or staleness only as a color: diamonds, dashes, and the legend exist so the picture still works in greyscale.

The API the page uses:

- `GET /api/health`
- `GET|POST /api/targets`, `DELETE /api/targets/:host` (disable, not delete)
- `GET /api/graph`
- `GET /api/nodes/:id` and `GET /api/nodes/:id/latency`
- `GET /api/edges/:id/latency`
- `GET /api/events`

If you add a field the page reads, add it in `web::tests` as well.

## Demo data

`mock::seed_history` writes six hours at a five-minute step for google.com, yahoo.com, and cloudflare.com, UDP only, two flows, both families. The peer shift is 90 minutes before the seed's "now". If you change the topology, update `probe::mock` tests and the paragraph in the README that describes what the picture should show. Do not point the demo at real addresses.

## Things not to do

- Do not require root in tests or in `pathweb demo`.
- Do not store differential link delay as if it were a measurement.
- Do not key IP nodes by (target, ip). Sharing is the product.
- A silent tail after the last reply is `ph|{router}|unreached|{gap}`, not `ph|{router}|{destination}|{ttl}`. Different targets that die behind the same router must share those diamonds. Keep at most `MAX_UNREACHED_TAIL` of them.
- Do not allocate a new placeholder per trace. The key is the contract.
- Do not silently catch a raw-socket `EPERM` and keep "probing". The user needs the `setcap` hint.
- Do not add a `LICENSE` file unless the copyright holder has chosen one. The README records that the choice is still open.
