# Architecture

pathweb turns repeated traceroutes into one graph. The interesting problems are not "send a packet with a TTL" — they are identity (when is this hop the same router we saw yesterday, or on the way to a different target?) and time (when did a shared edge stop being shared?).

## Components

```mermaid
flowchart LR
  subgraph control
    CLI[CLI and config]
    Sched[Scheduler]
  end
  subgraph discover
    Real[Linux prober]
    Mock[Mock prober]
    Plan[graph::plan_trace]
  end
  subgraph memory
    Store[(SQLite)]
    Bus[Event bus]
  end
  subgraph show
    HTTP[axum JSON API]
    UI[Embedded dashboard]
  end
  CLI --> Sched
  Sched --> Real
  Sched --> Mock
  Real --> Plan
  Mock --> Plan
  Plan --> Store
  Store --> Bus
  HTTP --> Store
  UI --> HTTP
  Bus --> Log[Log subscriber]
```

The prober does not know about SQL. It returns a `RawTrace`: a destination, a flow id, and a list of TTLs that either have an address and an RTT or are silent. `plan_trace` names each hop. The store upserts those names. The scheduler is the only thing that loops. The web process can run without the scheduler (`pathweb serve`) because the database is the whole product.

## Why SQLite

The access pattern is a single writer on one machine: upsert a node by address, append a sample, ask for "everything seen in this window". That is an indexed table, not a traversal engine. An embedded file needs no server, copies with the laptop, and gives a transaction so one trace is merged entirely or not at all.

A graph database would earn its keep if we were walking millions of edges with variable-depth queries. A traceroute web is thousands of routers. Joining `path_hops` to `nodes` for a time window is milliseconds. Shipping Neo4j or Kuzu beside a traceroute tool would be the expensive part of operating it, for a query shape SQL already answers.

`SqliteStore` is a concrete type, not a trait object, so the queries stay readable. The operations the rest of the program actually calls — `ingest`, `graph`, `latency`, `upsert_target` — are the boundary. A later backend implements those methods. SQL does not leak into the scheduler or the handlers.

Schema changes are `sql/00N_*.sql` plus a `PRAGMA user_version` bump in `store::migrate`. `001` is the graph. `002` adds per-target probe settings, pause, and the in-progress path flag.

## Data model

```mermaid
erDiagram
  targets ||--o{ paths : has
  targets ||--o{ target_addrs : resolves
  paths ||--|{ path_hops : contains
  nodes ||--o{ path_hops : appears
  nodes ||--o{ edges : src
  nodes ||--o{ edges : dst
  nodes ||--o{ observations : sampled
  edges ||--o{ observations : sampled
  nodes o|o| nodes : merged_into
```

- **targets** — a hostname, an interval, and whether probing is on. Pause skips the schedule. A requested scan runs one round anyway. Protocol, address family, flow count, max TTL, and timeout may override the daemon config; NULL inherits it. Archiving stops probing and keeps paths. Purging deletes the row and the paths that only it used.
- **nodes** — `local` (this host), `ip` (unique on the address), or `placeholder` (unique on its key). `merged_into` hides a placeholder after the hop starts answering.
- **edges** — a directed pair. `seen_count` is how many traces traversed it, not how many unique flows.
- **paths** — one row per distinct hop list for a `(target, destination, protocol, flow key)`. Seeing the same list again only moves `last_seen`. A different list inserts a new row, so the old edges stop being refreshed and can fade.
- **path_hops** — the node ids of that path, position 0 being local.
- **observations** — one sample per hop per trace: timestamp, RTT in microseconds or null, and a responded flag. The row also carries the incoming edge id, so a chart on the edge matches the hop you land on.
- **events** — the same JSON the in-process bus publishes, for the dashboard ticker after a restart.

Timestamps are unix milliseconds. The browser and SQLite then agree without a timezone crate.

## A probe round

```mermaid
sequenceDiagram
  participant S as Scheduler
  participant P as Prober
  participant D as SQLite
  participant B as Event bus
  participant UI as Dashboard
  S->>D: begin_probe (status = probing)
  S->>B: round started
  S->>P: resolve, then one job per address and protocol
  loop each flow id, each TTL
    P->>P: register match key, send, wait or time out
    P-->>S: hops so far
    S->>D: ingest Growing (newest hop only)
    D-->>B: hop observed, new edge
    B-->>UI: SSE
  end
  S->>D: ingest Finalize (close the path, no second copy of the samples)
  D-->>B: path discovered or changed
  S->>D: end_probe (idle, or last_error)
```

Flows for one address run concurrently, but a single task owns the sockets. It paces sends (`pps`) and matches replies, so hop-limit changes cannot race and a late reply from TTL 4 cannot be credited to TTL 5: the match key includes the nonce that was inside that probe (UDP checksum, TCP sequence, or ICMP sequence), not merely the flow id.

The scheduler probes one target at a time. Overlapping targets would multiply the packet rate and the socket ownership problem. The interval is per target; a slow trace delays the others, it does not start a second copy of itself, because the target is claimed before the trace.

## Unknown hops

A silent TTL has no address. Allocating a fresh star node every round would break the graph: the edges between the real routers on either side would never line up, and the picture would fill with ghosts.

A placeholder is named by three things:

1. The nearest known hop before it (or `local`).
2. The nearest known hop after it.
3. The TTL.

The encoded key is `ph|{target host}|{last responder}|{offset}`. Offset 1 is the hop immediately after that responder. The next router is not in the key, and neither is the resolved address: a name with many addresses is still one target, so those probes share one run of diamonds. A second trace to the same host that sees fewer stars and then a real router reuses the shared prefix and branches where the routes differ.

A different target host does not share the diamond. Silence at the same anchor and offset is not evidence of the same router. The graph keeps two nodes and may draw a dotted "possibly the same" hint between them. A later reply on one target adds that address as its own node and leaves the diamond in place for traces that still time out.

The destination address is always known — we sent the packets there — even when it never replies, so the target is still a node. It is not an anchor. A long run of timeouts after the last real reply keeps at most three diamonds, using the same offset keys. The prober also stops after three consecutive timeouts once something has answered (five if nothing has).

```mermaid
flowchart LR
  L[local] --> A[192.0.2.1]
  A --> P["placeholder ph|google.com|192.0.2.1|1"]
  P --> B[198.51.100.1]
  B --> G[google.com]
  B --> Y[yahoo.com]
```

When a later trace gets a reply at that TTL, the planned hop carries `resolves`: the placeholder key this position would have had if it had stayed silent. The store points the placeholder's edges, path hops, and loss samples at the real IP and sets `merged_into`. The placeholder disappears from queries. Both targets that shared the diamond now share the router, which is what we wanted.

If the neighbors change, the key changes. The old placeholder is a different uncertainty and is left to go stale. We do not guess that two diamonds with different anchors are the same box.

Two consecutive stars between the same anchors get different keys because the TTL differs.

## How paths merge

Node identity is global, not per target.

- The same IP, seen toward google.com and toward yahoo.com, is one `nodes` row. The UI lists both names on it.
- An edge is the pair of node ids. If both targets traverse it, `seen_count` goes up and the edge's target list has both names.
- Divergence is just an edge that only one target traverses. Nothing extra is stored to "mark a branch".
- A flow that changes its hop list inserts a new `paths` row. Edges that only the old list used stop receiving samples. Within the selected time window they are still drawn, with `stale: true` once `until - last_seen` exceeds `stale_after`. Narrow the window and they drop out. That is the "they used to share this, they don't anymore" picture.

Placeholder resolution rewrites the old path's hop list and fingerprint before we decide whether the route changed. "The star answered" is a `PlaceholderResolved` event and stays one path. "The next router is a different address" is `PathChanged` and a second path row.

## Latency

Samples are the probe round trip to a hop. Subtracting two RTTs and calling it the link delay is wrong often enough (asymmetric return paths, queueing on the way back) that the charts do not do it. An edge's samples are copies of the downstream hop's samples, which is the number an operator means by "this step feels slow".

Buckets are aligned to the unix epoch, not to the first sample in the query. A point should not jump from one candle to the next just because an older sample aged out of the window. Empty buckets are omitted so the chart shows a gap instead of a zero candle.

p90 is nearest-rank: sort the successful RTTs, take index `ceil(0.90 * n) - 1`. Losses are counted beside that and are not invented as a huge RTT. A timeout is a missing reply.

A spike event fires when a sample is above `spike_factor` times the average of the previous successful samples for that node (up to 30) and above `spike_floor_ms`. The first samples have no baseline and do not alert. Nothing consumes spikes except the log and the event table; a notifier would subscribe to `LatencySpike`.

## Events and enrichment

`EventBus` fans a `PathEvent` out to `Subscriber`s. `LogSubscriber` prints round start, round end, path changes, and target edits at info, and keeps per-hop lines at debug. The store writes the same JSON into `events`. `LiveHub::sync` walks that table in id order and publishes each new row once, which is how a `target scan` from another process shows up in a daemon that is already running, and how `/api/live` (server-sent events) reaches the page. A live round ingests with `IngestPhase::Growing` after every TTL and `Finalize` when the flow stops, so the page can highlight the new hop without laying the whole graph out again. Subscribers must not block and must not re-enter the store while a caller still holds it. Adding a notifier is a new `Subscriber`, not a change to the prober.

`Enricher` fills optional fields: PTR, ASN, a name, a place. It never creates or merges nodes. An address with no enrichment is still that address. `Chain` keeps the first non-empty value, so a local table can answer ASN and DNS can still answer PTR. The offline table is longest-prefix match over a TSV (one hash map per prefix length). MaxMind, if someone wants it, is another `Enricher`. Lookups may block; the scheduler runs them with `spawn_blocking` and a short timeout, and caches the result for the process.

Demo mode does not call DNS. The mock fabric writes labels through `apply_enrichment`, which is the same store method a real enricher uses.

## Mock fabric

`probe::mock` is a fixed ISP drawn with TEST-NET and `2001:db8` addresses. Every target shares the CPE, one silent aggregation hop, and the ISP edge, then splits. Even and odd flow ids take different core routers. Google's peer address changes at `peer_shift_ms`, so a six-hour seed contains an edge that goes stale about 90 minutes before "now".

Occasional loss is recorded by keeping the address and clearing the RTT. A real timeout would hide the address and create a placeholder; doing that at random would fill the demo with ghosts. The designed silent hop is a true placeholder. The mock says this in its module docs so nobody treats those loss samples as a claim about how the live prober behaves. The live prober only sets an address when a packet came back.

## What the web server is

axum serves `/api/*` from the store and everything else from files embedded with `include_dir`. The page is HTML, CSS, `web/app.js`, `web/views.js`, and the vendored libraries in `web/vendor/`. Filters are query parameters, so two tabs can look at different slices.

The color scale is the viridis stops (yellow through purple). Unknown hops are not on that scale; they are grey diamonds. Stale edges keep their color but drop opacity and become dashed, so "old and slow" is not confused with "currently slow". An edge that many traces share is drawn thicker. The width is logarithmic in `seen_count`, so a trunk reads heavier than a one-off branch without a single popular edge swallowing the picture.

## Origins

A trace records the attachment it was sent from. The stable key is `iface~source~gateway`: the interface of the default route, the source address on that interface, and the gateway (`link` when the route is on-link). Public IP and ASN are attributes of an `origin_sessions` row when a lookup succeeds. They are not part of the key, because a CGNAT pool can rotate the public address without moving the first hops, and the lookup is allowed to fail.

Coming back to the same attachment reuses the origin node and opens a new session. A change of key emits `OriginChanged`. Paths and observations store `origin_id`. The graph filter `origin` keeps only paths from that attachment; routers those paths share with others are still drawn. A silence before any reply is `ph|{target}|{origin key}|{offset}`, not a single global `local` node. Known addresses still merge across origins.

The SQL for this lives in `sql/004_origins.sql` and is reached only through `SqliteStore::record_origin` and `list_origins`. A later store can implement those two methods without the rest of the program learning a new schema.

## Views

The same elements can be drawn several ways. `web/views.js` is the registry. A view is a name plus `run(cy, ctx)` that returns a Cytoscape layout. The shell (`web/app.js`) decides when to run one: the view menu, Relayout, a filter change, or Focus. It does not know how positions are chosen. Add a view by calling `PathwebViews.register` and adding an option to the view menu.

Why these three, and not one algorithm:

- **Layered** ranks come from `src/layout.rs`, not from the minimum TTL stored on the node. Minimum TTL puts a router in the first column it was ever seen in, so a path that reaches it later has to draw backwards. The rank is the longest path from an origin after the lightest edge of each cycle has been set aside as feedback. A target with nothing downstream is then pinned to the last rank, and a short path reaches it with one long forward edge. Dummy nodes fill the columns that edge skips, so the line bends around the hops in those columns instead of cutting through them. Feedback edges are drawn dashed and are the only edges allowed to point backward. The column is not the TTL; labels and the detail panel show the observed TTL separately. Inside a rank, a few barycenter sweeps reduce crossings. Rank direction follows the viewport: a tall window flows top to bottom, a wide window flows left to right. dagre is vendored but not used for this: its network-simplex ranker minimizes total edge length, which is what pulls a node back toward the short path.
- **Web** uses fCoSE (`cytoscape-fcose`). It starts from the positions the previous view left behind (`randomize: false`), then lets edge forces pull. A heavily observed edge is shorter and stiffer, so shared routers sit at the joints between targets. This is the picture of domains interconnecting. It is a force layout on purpose: the layered view is for reading a path, the web is for seeing what is shared.
- **Focus** is Cytoscape's built-in concentric layout. Distance is an undirected breadth-first search from the chosen hop, so the selection is the center and each ring is one hop further. Double-click a hop, or use Focus here. Clicking another hop while this view is active re-roots, and the breadcrumb walks back. One click in the other views still opens the candlestick and only highlights the directed cone through that hop (ancestors and descendants); everything else dims.

Transitions are the layout's own animation from the current coordinates, so a view change warps instead of being replaced. The duration shortens as the graph grows and turns off past about 1,800 nodes. A live hop does not re-run the layout: the new node fades in next to the hop it was reached from, and existing nodes stay put. A filter fades removed elements out before they are deleted.

**Chains.** A run of three or more degree-1-in, degree-1-out hops (not a target, not the origin) can collapse into one "n hops" node. The real nodes are hidden, not deleted. Expanding puts them back and lays the view out again.

**Fisheye.** A toggle, not a view. While the pointer is over the canvas, positions inside a fixed screen radius are pushed outward with the Sarkar–Brown distortion and restored when the pointer leaves. The base positions are the last layout. It does not change the model.

**Possibly the same.** Dotted edges between diamonds that share an anchor and offset on different targets are hints. They are not traceroute edges, they are excluded from rank, force, focus distance, and path highlight, and a checkbox hides them.
