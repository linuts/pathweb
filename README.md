# pathweb

pathweb is a continuous **path mapper** for Linux. You pick target hosts. pathweb traces them over and over, on purpose, across IPv4 and IPv6, and keeps every hop it has ever seen in one database. Paths to different targets merge: a router both of them pass through is one node. The local dashboard draws that web, colors it by round-trip time, and shows when a previously shared hop stops being shared.

This is not a one-shot traceroute. A normal traceroute prints a single mixed route and exits. Load balancers (ECMP) spread flows across different routers, so that printout is often a collage. pathweb holds the flow identity constant for one series of TTLs (the Paris / Dublin traceroute idea), then changes it to enumerate the other branches, and stores the result so the picture accumulates.

## License

Not chosen yet. MIT or Apache-2.0 are the two candidates; treat the tree as all-rights-reserved until a `LICENSE` file lands.

## What you need

- Linux (live probes use raw sockets). The dashboard and `pathweb demo` compile anywhere the tests run, but only Linux sends packets.
- Rust 1.85 or newer (`rustup update stable`).
- For real probes, the `CAP_NET_RAW` capability. Full root is not required.

```bash
cargo build --release
sudo setcap cap_net_raw+ep target/release/pathweb
getcap target/release/pathweb
```

`setcap` is tied to that inode. Rebuild and the capability is gone; run `setcap` again. A local firewall that drops outbound UDP/33434 or inbound ICMP time-exceeded will look like a wall of unknown hops.

## Try the dashboard with no privileges

`demo` fills a SQLite file with a simulated ISP (documentation addresses only), then keeps "probing" it so the graph stays fresh.

```bash
cargo run --release -- demo
# dashboard http://127.0.0.1:8080
```

The database is `pathweb-demo.db` in the current directory. Run `pathweb demo --reseed` to throw it away and build it again. Nothing is sent on the network.

You should see one web, not three separate trees: google.com, yahoo.com, and cloudflare.com share the home gateway and the ISP, then split. A grey diamond is a hop that never answers. After the seeded history, Google's old peer is still in the window but drawn faded, because probes stopped using it.

![Force layout: shared upstream, unknown-hop diamonds, and a faded old peer](docs/screenshots/force-graph.png)

The same web in hop columns. IPv4 is the upper path and IPv6 the lower one. Dashed grey edges are the Google peer that probes stopped using.

![By hop: two address families, ECMP cores, and the stale peer](docs/screenshots/by-hop.png)

Click a hop for its identity and the candlestick chart (min, average, p90, max).

![google.com hop detail and six hours of round-trip candles](docs/screenshots/hop-candles.png)

An edge chart is the round trip to the hop it lands on. This one is the retired peer: the candles stop when the route moved.

![Stale edge into the old Google peer](docs/screenshots/edge-candles.png)

The target menu, address family, and the add-host box filter and extend the same graph.

![Filtered to google.com over IPv4, with a host ready to add](docs/screenshots/filters.png)

A real capture (UDP/ICMP to google.com and wikipedia.org from this network). The shared gateway is one node, the silent hops just after it are shared diamonds, and the many google.com stars are the different addresses that name resolved to, fanned out vertically instead of stacked into a ribbon. The activity log under the legend is the full event text, not a single truncated line.

![Real paths to google.com and wikipedia.org](docs/screenshots/real-wikipedia.png)

A target reached in 2 hops on one trace and 9 on another used to sit in the early column, so the long path drew backwards. Ranks are the longest path from the origin, and the target stays on the last column. The label is the observed TTL, which is no longer the column.

![Before: the long path runs backwards](docs/screenshots/span-before.png)

![After: both paths point forward](docs/screenshots/span-after.png)

## Watch real paths

```bash
cp pathweb.toml.example pathweb.toml
# edit targets, intervals, protocols
./target/release/pathweb daemon --config pathweb.toml
```

Or skip the file and add hosts to the default database `pathweb.db`:

```bash
./target/release/pathweb target add google.com --interval 120
./target/release/pathweb target add yahoo.com --interval 180
./target/release/pathweb target list
./target/release/pathweb daemon
```

`target add` asks the running daemon to probe immediately and prints the dashboard URL. The daemon also accepts changes without a restart:

```bash
./target/release/pathweb target edit google.com --protocols udp --ip 4 --flows 2 --max-ttl 20 --timeout-ms 600
./target/release/pathweb target pause yahoo.com
./target/release/pathweb target scan yahoo.com          # one round, even while paused
./target/release/pathweb target resume yahoo.com
./target/release/pathweb target remove yahoo.com --keep
./target/release/pathweb target remove old.example --purge --yes
```

`--keep` stops probing and leaves the paths in the graph. `--purge` deletes paths that only that host used; hops still used by another target stay. The dashboard has the same actions, and purge asks you to confirm. An empty `--protocols` or `--ip` clears that override so the host inherits the daemon config again.

One trace, printed and stored:

```bash
./target/release/pathweb probe google.com --flows 4
```

`pathweb serve` only opens the dashboard, which is useful if another process is the one probing, or you just want to look at a database.

The UI is served by the binary itself (no Node build, no CDN). It binds to `127.0.0.1:8080` unless you pass `--listen` or set `[server] listen`. There is no authentication; do not expose it on a public interface.

## Dashboard

- **Layered** is the default view: hops sit in ranks by distance from the origin, with crossings reduced, and a shared trunk is drawn thicker. **Web** relaxes the same graph into a force layout so shared routers read as intersections. **Focus** re-roots the picture on a hop (double-click it, or use Focus here) and animates. The fisheye lens magnifies whatever is under the pointer. Switching views animates; it does not jump.
- Filters: target, IPv4/IPv6, UDP/ICMP/TCP, and a time window.
- Node and edge color is round-trip time from this host, on a viridis-style scale (yellow is fast, purple is slow). The legend is in the footer. The scale is sequential and distinguishable without relying on red/green.
- **Diamonds** with a dashed border are unknown hops (`*`). A run of them after the last reply is shared by every target that went silent behind the same router, instead of a private chain per destination. Only three of those diamonds are kept; the target itself is still a node at the end.
- The graph fills the window. Hop columns wrap onto extra bands when a path is wider than the screen, and branches are spaced vertically so the picture is not a flat ribbon. Labels show for the host, the targets, and unknown hops; other labels appear on hover or when you zoom in.
- **Dashed, faded edges** were inside the time window but have not been seen within `stale_after_secs` (default 45 minutes). That is how a split shows up after two targets stop sharing a next hop, or after a peer change.
- Click a hop for its identity (address, PTR, ASN if enrichment knows) and a candlestick chart: wick is min–max, body is average to p90, and the grey marks underneath are loss in that bucket. Edge clicks use the round trip of the hop the edge lands on. Traceroute cannot honestly measure the delay of a single link; the chart does not pretend to.
- The page keeps an EventSource on `/api/live`. Each TTL is drawn as the reply (or the timeout) comes in, with a short highlight on the new hop, and the activity log under the legend grows at the same time. The target list shows probing, paused, the next-round countdown, how many paths were found, and the last error (a missing `CAP_NET_RAW`, a DNS failure, an unreachable address). Adding a host queues a round immediately.
- The daemon's own log, at the default `info` level, is one line when a round starts (protocols and flow ids) and one when it finishes. Individual hops are `debug`.

## Configuration

See [`pathweb.toml.example`](pathweb.toml.example).

| Key | Meaning |
| --- | --- |
| `protocols` | `udp`, `icmp`, `tcp`. UDP is the one to trust for ECMP. |
| `flows` | How many distinct flow ids to send per address and protocol. |
| `pps` | Global packet rate. Probes are easy to turn into a flood. |
| `stale_after_secs` | Age at which an edge fades but stays in the window. |
| `enrich.reverse_dns` | PTR lookups via the system resolver. Off in demo mode. |
| `enrich.asn_tsv` | Optional offline prefix table. Format in [`examples/asn.tsv`](examples/asn.tsv). |

On startup, every `[[targets]]` entry is upserted. Hosts that exist only because of `target add` are kept. Deleting a line from the file does not delete history.

## How a flow is identified

ECMP hashes a specific set of header fields. If those fields change when the TTL changes, each hop is a different path and the trace is garbage. pathweb keeps them still:

| Probe | Held constant (the flow) | Varied, so replies can be matched |
| --- | --- | --- |
| UDP | Ports, and the IPv4 identification | UDP checksum, via a small payload. The checksum is inside the 8 bytes every ICMP error quotes. |
| TCP | Ports, and the IPv4 identification | TCP sequence number (also inside those 8 bytes). |
| ICMP | Identifier, and the IPv4 identification | ICMP sequence. Some load balancers hash the sequence too; prefer UDP when the paths matter. |

IPv6 flow labels are left at 0 so the kernel does not invent a new one per TTL. A fixed count of flows is sent every round (not the full Paris confidence bound). Raise `flows` to look harder for rare branches. The cost is time and packets.

## Layout of the repo

| Path | Role |
| --- | --- |
| `src/probe` | Packet build/parse, the Linux raw-socket engine, the mock fabric |
| `src/graph.rs` | Stable hop identities, including placeholders |
| `src/store.rs` | SQLite merge, queries, latency samples |
| `src/stats.rs` | Min, max, average, nearest-rank p90, buckets |
| `src/events.rs` | In-process events for future notifiers |
| `src/enrich.rs` | PTR and the offline prefix table |
| `src/sched.rs` | Per-target interval loop |
| `src/web.rs` and `web/` | HTTP API and the embedded dashboard |
| `ARCHITECTURE.md` | Data model and why the pieces are shaped this way |
| `AGENTS.md` | Notes for people and agents changing the code |

## Development

```bash
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

Tests never open raw sockets. They drive the planner, the packet parser (with synthetic ICMP quotations), the mock fabric, SQLite merge, and the HTTP handlers. GitHub Actions runs fmt, clippy, and `cargo test` on Ubuntu.

## What this version does not do yet

- Notifications are events on an in-process bus (`LogSubscriber` plus a row in the `events` table). There is no webhook, mail, or desktop notifier. The trait is the extension point.
- ASN and geolocation are a trait plus an optional TSV. There is no MaxMind or IP2Location reader. Drop one in behind `Enricher` without touching the store.
- The prober sends a configured number of flows. It does not implement the full multipath-detection stopping rule from the Paris paper.
- The dashboard has no accounts. Bind it to localhost.
- IPv6 extension headers are not parsed. Probes we send do not use them. A quotation that starts with a hop-by-hop header will be ignored.
- Edge RTT is the downstream hop's round trip, not a subtraction of the two hops. Differential link delay is too noisy to chart honestly.

Design notes, including why SQLite and how unknown hops stay stable, are in [ARCHITECTURE.md](ARCHITECTURE.md).
