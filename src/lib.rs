//! pathweb maps every path from this host to the targets you care about,
//! and keeps mapping them.
//!
//! A normal traceroute prints one route and exits. Load balancers make that
//! route incomplete: a later packet to the same name can leave through a
//! different core router, and a second target often shares the first few hops
//! before the paths split. pathweb probes with a fixed flow id (Paris/Dublin
//! style), varies that id on purpose, and writes every hop into one database.
//! The same router seen on the way to two names is one node, so the dashboard
//! is a web rather than a stack of unrelated traces.
//!
//! Silent hops are placeholders keyed by the known routers around them, so
//! they do not shatter that web, and they collapse into the real address if
//! the hop starts answering.
//!
//! Start with the module map:
//!
//! * [`probe`] sends packets, or pretends to ([`probe::mock`]).
//! * [`graph`] names each hop, including the placeholders.
//! * [`store`] merges those names into SQLite.
//! * [`stats`] turns round-trip samples into min / max / average / p90.
//! * [`events`] is the hook for future notifiers.
//! * [`sched`] repeats the work.
//! * [`web`] serves the dashboard.

pub mod cli;
pub mod config;
pub mod enrich;
pub mod error;
pub mod events;
pub mod graph;
pub mod layout;
pub mod model;
pub mod origin;
pub mod probe;
pub mod sched;
pub mod stats;
pub mod store;
pub mod web;
