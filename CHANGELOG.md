<h1 align="center">
    <img width="90px" height="auto" src="https://raw.githubusercontent.com/jamesgober/jamesgober/main/media/icons/hexagon-3.svg" alt="Triple Hexagon">
    <br><b>CHANGELOG</b>
</h1>
<p>
  All notable changes to <code>bouncer-io</code> will be documented in this file. The format is based on <a href="https://keepachangelog.com/en/1.1.0/">Keep a Changelog</a>,
  and this project adheres to <a href="https://semver.org/spec/v2.0.0.html/">Semantic Versioning</a>.
</p>

---

## [Unreleased]

## [0.12.1] - 2026-12-04

Fixes a live request under a live connection being denied 503, and lets the `net-io` feature take net-io 0.8. `docs/release/v0.12.1.md` has the details.

### Fixed

- A request released after its connection closed could change the cell it had once belonged to, when that cell had already been reused for a request under another connection. The reused request's record of its connection then pointed at the wrong generation, and its next full check denied it `Unavailable` and marked it revoked, though it and its connection were both live. A request counted against a connection that was released and reused in the same moment could do the same. Each cell now keeps its live-request count in a word that holds its own generation whatever the cell is used for, and a request's parent sits in a word no count touches, so a late update aimed at an earlier generation changes nothing (D-149).

### Changed

- The `net-io` feature accepts net-io 0.7.2 up to 0.8.x, so a server on net-io 0.8 can take bouncer without another bouncer release. The `Gate` trait and every type bouncer uses are the same in both; bouncer's code is unchanged. Until a serve-net on net-io 0.8 is published, a fresh lockfile that also holds serve-net 0.10 gets two net-io copies, and bouncer's gate no longer matches serve-net's; `cargo update -p net-io@0.8 --precise 0.7.3` puts them back on one. An existing lockfile keeps its one copy (D-150).

## [0.12.0] - 2026-11-25

A revocation no longer refuses binds on tickets issued after it, budget classes meter work on long-lived connections, and the tests run on serve-net 0.9. `docs/release/v0.12.0.md` has the upgrade notes.

### Added

- `BudgetClass`, `Budgets::class_rate`, `Ticket::charge` and `Ticket::charge_n`: a budget the application names and charges as often as the work it meters happens, such as once per WebSocket message. Keyed by account, else session, else client. Over budget refuses that one charge and leaves the ticket live (D-148).

### Changed

- A bind is judged by the revocations made during its ticket's life, the same rule as every checkpoint. Before, a bind was checked against every revocation still in the table, so revoking a session or account also refused that key on new requests and upgrades until cleanup removed the entry. A ticket issued before a revocation that binds the key afterwards is still refused. To keep a key out of new tickets, ban it (`Directive::revoke_and_ban`) (D-147).
- The tests and `examples/guarded_http.rs` run on serve-net 0.9.0. The `net-io` feature stays on net-io 0.7.2, the version serve-net 0.9 uses.

## [0.11.0] - 2026-11-13

The `net-io` feature moves to net-io 0.7.2, and the tests and example to serve-net 0.8.1. Every serve-net from 0.4.0 to 0.7.1 is yanked for security defects, and serve-net 0.8 is built on net-io 0.7. bouncer's own API is unchanged. `docs/release/v0.11.0.md` has the upgrade steps.

### Changed

- The `net-io` feature requires net-io 0.7.2 or later (from 0.6.2). The `Gate` impl, the id and tag conversions and `NetIoEjector` use net-io 0.7's types, so a server must be built on net-io 0.7 too, such as serve-net 0.8 (D-146).
- The tests and `examples/guarded_http.rs` run on serve-net 0.8.1.

### Fixed

- Builds clean under clippy 1.100. The instruction-count gate in CI finds the bench binary through Cargo's output, since Cargo 1.100 no longer builds it in `target/release/deps` (D-145).

## [0.10.0] - 2026-11-11

The API simplified after an audit against the simple-API rule (D-136, `dev/API-AUDIT-0.10.md`), and every finding of an independent security and performance review fixed (D-137 to D-143). A breaking release: `docs/release/v0.10.0.md` has the migration.

### Security

- Shared-address protection now needs evidence a client cannot mint: distinct accounts, not sessions, or ranges the deployment names. A shared address keeps ceilings: a throttle on it slows it at the door, a second threshold while it is throttled bans it, its strikes do not add up to a prefix ban, and only named ranges stop escalation (D-137).
- Clients named by a forwarded header are charged the door budgets, once per request (D-138).
- A full strike counter table no longer ignores strikes: the counter with the fewest strikes gives up its slot, and each counter is judged idle by its own kind's window (D-139).
- An unverified datagram earns no exemption from the allow list or the trusted proxies (D-140).
- Concurrent allow-list replacements can no longer leave the door skipping the list (D-143).
- `Collected::clear` and `truncate` also wipe bytes written through `spare` and not committed (D-143).
- A connection whose concurrency probe path is full is refused instead of admitted uncounted, and the concurrency tables are sized at four times the tickets; the tenant in-flight limit likewise (D-144).
- An automated actor's throttle of an allow-listed source is refused, as its bans are.

### Added

- `BouncerError::Refused(Refusal)` and `From<Refusal> for BouncerError`, so `bouncer.door(peer)?` works in a function that returns `BouncerError`.
- `Target::FingerprintIn` and `From<BanKey> for Target`: a directive bans and lifts every key that `ban` and `lift` take. A revocation or a throttle of `FingerprintIn` is `InvalidTarget`.
- Blanket impls of `EventSink`, `Ejector`, and `DenialFormat` for `Arc<T>`, and of `Persistence` and `VersionAnchor` for `Box<T>`.
- `SharedAddresses` and `BouncerBuilder::shared_addresses`: detection by accounts (the default), named ranges, or off.
- `BouncerBuilder::strike_capacity` (default 262,144), `Capacity::strike_counters`, `DEFAULT_STRIKE_CAPACITY`, and the sampled signal `STRIKE_TABLE_FULL` (`bouncer.strike.table_full`).
- `Bouncer::apply_all`: a batch of directives, with the administrator prefix set built once (D-142).

### Changed

- `Bouncer::ban` and `Bouncer::lift` take a key (`impl Into<BanKey>`). A duration, an actor, a reason, or evidence goes through `apply(Directive::ban(key)...)` or `apply(Directive::lift(key)...)`.
- `ConnId` is now `ConnectionId`, `Ticket::conn` is now `Ticket::connection`, and `Subject::conn` is now `Subject::connection`.
- `BouncerBuilder::try_build` is now `build`.
- The builder takes its plug-ins by value: `event_sink`, `ejector`, `denial_format`, `clock`, `persistence`, and `version_anchor` accept `impl Trait + 'static`. An `Arc` (or a `Box` of a store) still works.
- `Delta::last` is now `Delta::last_sequence`.
- `ipv6_lengths` must include 64, where an address ban is kept.
- A full revocation table reclaims, inline, what no live ticket needs before it refuses, so a bouncer with no maintainer thread does not stay full (D-141).
- Administrator prefixes are kept by prefix (O(log n) to add or remove), and listed in prefix order.
- `bind_fingerprint` no longer allocates once compound fingerprint bans exist, and the per-thread caches hold four bouncers.
- `door_at` documents that its time must come from the bouncer's clock.
- The crate-level docs describe the crate as it is, Tier 1 first. `docs/API.md` lists every public item.

### Removed

- `BanSpec` and `LiftSpec` (use `Directive::ban` and `Directive::lift`).
- `Ticket::is_cancelled` (use `checkpoint().is_deny()`).
- `Refusal::Posture` and `MetricsSnapshot::refused_posture`: nothing produced them; the strict posture refuses through the door budgets (`Refusal::OverBudget`).

## [0.9.3] - 2026-11-11

### Changed

- The `net-io` feature requires net-io 0.6.2 or later (D-134), the version serve-net 0.7 requires and the one tested; 0.6.0 and 0.6.1 carry defects fixed in 0.6.2.
- Behind serve-net 0.7, the `Bouncer` is the server's gate as it is, and each request takes its connection's ticket from `Envelope::gate_tag()` (D-134). `examples/guarded_http.rs` and the serve-net tests drop the map from connection id to tag and the wrapper type that kept it; `docs/INTEGRATION.md` shows the call.
- The net-io feature stays on net-io 0.6 until serve-net moves; it moves to net-io 0.8 with serve-net 0.8, for the soft close after a denial and `close_after_flush` (D-135).
- A new serve-net test sends four requests on one kept-alive connection and checks each is judged against that connection's ticket, the last after its session is revoked.

## [0.9.2] - 2026-11-08

### Security

- Persistence rollback is detected (D-128). With a `VersionAnchor` kept outside the store, a store put back from an older backup, or a journal cut after a whole batch, is refused at load (`PersistError::RolledBack`, `persist.rolled_back`) instead of bringing back lifted bans and losing newer ones. `FileAnchor` keeps the version in one small file; `BouncerBuilder::version_anchor` sets it. Without an anchor, nothing changes.

### Added

- `VersionAnchor`, `StoreVersion`, `FileAnchor`, `BouncerBuilder::version_anchor`, `PersistError::RolledBack`, and `signals::PERSIST_ROLLED_BACK`.

### Changed

- The door checks a blocked Bloom filter before the ban table (D-126), so most peers with no ban at any of their lengths never read the table, and the table probes only the lengths that may hold one. Alternating on one pinned core against 0.9.1: `door_at` 12 to 28% faster for admitted and random peers; banned peers about 15 ns slower, since they pay the filter first. Memory per ban 37.7 to 39.6 B.
- A peer covered by an administrator prefix is refused without hashing a reference (computed when the set is built) and without probing the automatic lengths unless the filter says one may hold a ban (D-127): about 28% faster. Which ban answers is unchanged.
- References are keyed SipHash-1-3 of the ban id alone. They were never stable across seeds, and are not now.
- NFR-2, NFR-3, and NFR-10 are the targets James decided on 2026-11-06 (D-125).

### Fixed

- A writer preempted inside a slot write no longer gets unrelated requests revoked (D-132). Readers gave up on a held slot after about 4 microseconds and failed closed, and a revocation probe that fails closed revokes the whole connection; on a busy machine that revoked requests nobody had revoked (2 of 40 stress runs on 0.9.1). Readers now wait for the writer to run again, yielding and then sleeping, for up to one second first.
- Every loom model spawns each participant (D-129). Models whose main thread acted right after a spawn never explored the other side running first; they pass with every schedule explored.
- `test_full_tracker_forgets_oldest_in_constant_time` bounds time by a ratio within the run, not by five seconds of wall clock, which a busy machine exceeded (D-131).
- `test_hammering_one_shard_while_banning_and_lifting` counts rounds to 100 on each side instead of counting them in half a second, which a load near 500 cut short (D-133).

## [0.9.1] - 2026-11-06

### Security

- No weak word bans an address flagged as shared (likely a NAT) any more, by any route (D-123). A directive from a local heuristic, a peer node, or a policy below confidence 70 aimed at a connection or request behind a shared address used to ban the address; it now bans the ticket's session (the documented default) and throttles the address. A decoy touch behind a shared address used to ban everyone behind it; it now bans the session and account and throttles the address, as a strike threshold does. An imported ban set by another node's local heuristics is refused when it covers a client that is shared here.

### Added

- Every public method has a runnable example (181 new; 301 doc tests).
- CI runs `cargo-semver-checks` against the latest release.

### Fixed

- Documentation that said something other than the code: the revocation rate limit applies every revocation and reports the excess (it said the excess was only observed); `shards` refuses 0 and more than 256; `tickets` rounds up to a multiple of the shard count; a decoy ban lasts the duration policy's length, not forever, and `Actor::Gate` cannot ban permanently; `Budgets::capacity` keeps at least 1,024 keys; `max_unchecked` is measured from the maintenance run that recorded the epoch; `ban_keys` applies to `ban` too; `Lifted::removed`, `FilePersistence::open`, the `DurationPolicy` fields, the import example's count, and three derive lists.

## [0.9.0] - 2026-11-05

### Security

- **A revocation could miss a connection or request that was running when it was made.** If another thread moved the revocation epoch at the same moment (a connection closing with live requests, or another bouncer sharing the epoch), `revoke` returned and the ticket kept passing its checkpoints, including `before_commit`. Revocations now take their birth from the epoch move made after they are visible.
- **The door's concurrency budgets lost counts.** A count could land under a key that had just taken its slot over, and nothing ever returned it. With more keys than slots, every slot of the table ended up holding a stranded count, and newcomers then went uncounted. A second leak: a connection admitted with no free slot took a count back on release from the slot its key held later. Key and count now share one word, and a connection returns exactly what it was counted for.
- **A client named by a PROXY header could tell a ban from a spent door budget**, as a 403 against a 429. Both are now the same denial with the same effect on the ticket.
- **Maintenance could clean up a revocation that a proxied request still owed** while it waited for its client.
- **The `net-io` feature requires net-io 0.6.** net-io 0.5.0 was yanked for a slowloris defect in its reactor.

### Fixed

- The 0.8.0 notes said that an address's ban keys share one probe sequence. That design (D-104) was never switched on. It is now, and an anchored key uses at most four groups of its anchor's sequence, so one crowded prefix cannot slow lookups of the addresses inside it or of other prefixes.
- Registry shards shared cache lines. The ticket cycle at 32 threads falls from 162 ns to 58 ns median, and throughput rises from 99 to 333 million cycles a second.
- Unix-socket and named-pipe peers were all refused when loopback was a trusted proxy. They are now proxy hops, like a TCP peer from loopback.
- Under a clock of its own, the net-io gate read net-io's accept time against that clock's start, where a timed ban could look long expired. It now reads the bouncer's clock.
- The reseed count could underflow when two bans raced: a panic in debug builds, a bogus count in release.

### Added

- `DenialCode::http_status` and `DenialCode::from_http_status`.
- `benches/threads.rs`: the ticket cycle, and the door against the composition, at 1 to 32 threads.
- A second composition in the comparison benches, with a rate check per address and per prefix, the rate work the door does.
- Loom models L-9 (a revocation against epoch moves from elsewhere) and L-10 (a concurrency slot's takeover). L-6 now models the new counter.
- `docs/READINESS-1.0.md`.

### Changed

- The net-io gate's denial code is the HTTP status of the denial (403, 429, 503, 404, 401), which serve-net answers with. It was 1 to 5, which serve-net turned into 403 for every denial.
- net-io 0.6 for the `net-io` feature; serve-net 0.6.1 for the tests and the example.
- A concurrency tier counts at most 1,048,575 live connections per key.
- `door_at` is 13% faster for random peers than in 0.8.0, and the judgement of a peer is 16% faster. Ban insert is back to about 0.7.0's cost. Account revocation is about 33 ns slower, for the fix above.

## [0.8.0] - 2026-11-02

### Added

- `examples/guarded_http.rs`: a small site behind bouncer on serve-net, with an administrator's port.
- Feature `net-io`: bouncer as net-io's `Gate` (the door at accept, the client a trusted PROXY header names, the egress check before every write, strikes for slow-peer, PROXY, and TLS failures at close), `ConnectionGate`, the id, tag, and prefix conversions, and `NetIoEjector`, attached to a server after both are built.

### Fixed

- A revocation no longer catches connections admitted after it. An address that was revoked stayed locked out until maintenance removed the entry, forever on a bouncer with no maintainer, and a lift could not clear it. A revocation stops what is running; `Directive::revoke_and_ban` keeps a source out.
- Credential stuffing that moves to a new IPv6 /64 (or IPv4 address) for every attempt is banned at its /48 (or /24). Strikes also count at the widest escalation prefix, against the strikes escalation would need to get there (80 for an IPv6 /48 and 40 for an IPv4 /24 at the default threshold). Before, every source's counter stayed at one and nothing was banned.
- The people behind one carrier-grade NAT address are no longer refused as one client: an address flagged as shared is held to its prefix's door budget instead of one client's, throttled or not, so one person behind a NAT cannot get everyone behind it refused.

### Changed

- Door and lane rate budgets keep only a GCRA arrival time per key, beside the key in its slot, under rate parameters shared by the tier (rate-net 2.1's `GcraParams`; rate-net is now required at 2.1); concurrency counts sit beside their keys too. A rate key costs 16 bytes instead of 88, and an unknown peer misses the cache once per tier instead of twice.

- The ban table hashes with a keyed multiply mix instead of SipHash-1-3 and is rebuilt under a fresh key when an insert reaches the probe bound (`table.reseeded`); the door budgets hash under a key of their own.
- An address's ban keys from its family's shortest automatic length (/24, /48 by default) share one probe sequence, so the door reads one group for all of an address's lengths; a prefix with many banned hosts spills to its own sequence.
- Ban table slots are 32 bytes: memory per ban falls from 56 to 37.7 bytes. Keys that fit one word are stored exactly; longer ones as keyed 64-bit fingerprints, with the originals kept beside the table for listings, persistence, and sharing.
- `door_at` is 19% faster admitted, 12% faster for random peers, and 10% faster for banned peers than in 0.7.0, and `door` is 40% faster for random peers; account revocation is 20% faster; ban insert is about 5% slower.

## [0.7.0] - 2026-10-27

### Fixed

- Forged datagrams no longer spend a real source's budget. Unverified datagrams were charged at their prefix under the same key as the prefix's connections and verified datagrams, so a flood of forged UDP naming a victim's /24 or /48 could get the victim's TCP connections refused. They now have a prefix key of their own.
- Full budget tables no longer admit uncharged. Once both rate tiers were full of keys still limiting, newcomers passed with no budget at all; they are now charged together to one global cell at the prefix rate, as the design always said. The door's concurrency tables hold at least twice the ticket capacity, so held connections can no longer fill them and lift the per-address limit.
- A node channel carries only its own node's records. A hostile node could replay or forge another node's records to shorten or erase its bans, pin bans that node could not lift, or mark its records as seen so they were dropped. Records are no longer passed on; every node exchanges deltas with every other node.
- A restarted node's records reach its peers. Sequence numbers and log positions restarted at 1, so peers dropped the new records as seen.
- A ban an import evicts from a full table leaves the sharing ledger, which could otherwise grow without bound; one key holds the bans of at most 64 nodes; a channel's bans follow the placement rules of their actor and never cover a whole address family.
- A request issued while its connection was being released or revoked could pass every checkpoint; it is now revoked. Revoking a connection from one of its requests now stops the connection's other requests at once.
- Sharing converges. A lift was ordered against the held ban's local issue time in whole seconds (clamped to the node's start), and one merged ban per key could not apply "a node lifts only its own bans" in an order-independent way, so nodes could disagree after every delta was delivered. Each node's ban on a key is now kept apart with its stamp, and lifts are scoped: to their own node's bans, or to every node's for an administrator's lift delivered through the administration channel (`import(.., Actor::Admin(..))`).
- An enforced strike whose ban did not fit (the table full of bans it may not evict) left the striking peer running; it now revokes the ticket all the same (`StrikeOutcome::RevokedNotBanned`).
- Events documented as sampled (door refusals, identity budget refusals, expiries) were delivered once per occurrence; they are now sampled, at most 100 a second per signal, each carrying the count it stands for.
- A revoked ticket now reports the stronger code when a stronger revocation matches it later.
- A proxied request whose adapter never binds the client is reported once it has waited `max_unchecked` (at the next maintenance run), not only when it ends.
- The revocation epoch steps over `u64::MAX`, the mark of always-checking tickets (reachable only after 2^64 revocations).
- `Health::budget_load` counts the slots holding a key that has not recovered. It counted claimed slots, which reach 1 in normal use with many clients (recovered keys are reclaimed only when a slot is needed), so `is_ok` reported a healthy bouncer as unhealthy.
- `docs/API.md` named 0.5.0 as the current version.

### Changed

- Snapshots, journals, and deltas are format 2 (`SNAPSHOT_FORMAT` is 2): a lift records its scope. Format 1 files and deltas are read, and a format-1 snapshot is rewritten as format 2 when it is loaded; 0.5 and 0.6 refuse format 2 with `UnsupportedFormat`.
- `import` needs a node id (`NodeIdUnset` otherwise), as `export_delta` did.
- On a node that shares, a lift by an automated actor removes only that node's own ban on the key; another node's ban on it stays.

### Added

- Tests for threats T-1 (a peer that is not a trusted proxy cannot name a client), T-7 (a stream cut by revocation leaks at most the chunk in flight), T-18 (no printable value or event carries digest bytes), and T-20 (unverified datagram sources are never banned). Every test named in the threat table now exists under that name.
- The full T-6 stress run uses 32 threads, as the threat table states (10^8 checkpoints with concurrent revocations; no missed revocation).
- Timing tests for threat T-8 (`tests/timing.rs`, run with `--ignored` in release): admitted latency does not depend on neighbours' bans, and bind latency does not reveal digests near a banned one (Kolmogorov-Smirnov at p < 0.01, with a control that must separate).
- The soak (`tests/soak.rs`, NFR-13): 100,000 connections a second with bans and revocations running; checks for missed revocations and for heap growth after warming.
- A connection closed while requests under it are live reports them revoked (`revoke.applied`, reason `CONNECTION_CLOSED`); a wipe-and-eject event says whether the connection was ejected.
- Tests for every edge case of the plan that lacked one or was partly tested (16, 17, 22, 30, 32, 33, 34, 39, 40, 43, 45 to 48, 59, 67, 69, 71); test comments use the plan's numbering.
- A three-node simulation (`tests/cluster.rs`): partitions, a clock 30 seconds ahead, reordering, and duplication; every node agrees after healing.
- The decoder fuzz targets frame part of their inputs (magic, lengths, CRC), so mutations reach the record decoders behind the checksums.

---

## [0.6.0] - 2026-10-26

Optimisation, measured against compositions of existing crates.

### Changed

- The door: each prefix's keyed hash is computed once per check and shared
  by the ban lookup and the door budgets; the budget step hashes nothing when
  no budget is configured; an empty allow list is skipped. 149 -> 113 ns per
  admission with 1,000,000 bans (pinned).
- Tickets: a connection's latest request is written with a plain store and
  not cleared on release; release reads instead of swapping; door-generated
  connection ids come from the ticket cell; connections hold concurrency
  slots only when there are any. Issue and release 85 -> 45 ns.
- Binds read the clock only when a ban of their kind exists; shared-address
  detection counts with the door's latest second. About 76 -> 24 ns.
- Prefix keys hash over two words.

### Fixed

- Offender memory scanned itself to evict once full, so ban inserts slowed
  down without bound (median 3.5 µs at 1.2 million bans); it now evicts in
  constant time (457 ns). Lift tombstones had the same scan.

### Added

- `docs/PERFORMANCE.md`: the door against the same-job and the lookup-only
  compositions, every PLAN 11 target, the change from 0.5.0, and the method.
- Benches `comparison`, `perf` (pinned table), `storm` (T-12, the slow path,
  `#[track_caller]`), and `gate` with `scripts/gate.py`: a CI job that fails
  on a hot path more than 5% over its instruction-count baseline.

---

## [0.5.0] - 2026-10-23

Feature complete: persistence, sharing across nodes, escalation, offender
memory, shared addresses, lane and tenant budgets, posture, administration.

### Added

- Persistence: `Persistence`, `FilePersistence`, `LoadFailure`,
  `PersistError`, `SNAPSHOT_MAGIC`, `SNAPSHOT_FORMAT`; builder `persistence`,
  `mac_key`, `on_load_failure`, `max_wall_jump`, `strict_wall_jump`;
  `Bouncer::flush`. Bans, lift tombstones, and offender memory survive a
  restart, loaded before the first door check. A snapshot plus a journal,
  CRC32C on every record, an optional keyed BLAKE3 MAC chained across journal
  batches, crash-safe snapshot replacement, and a tolerated torn tail.
- Sharing: `NodeId`, `Delta`, `Sequence`, `ImportReport`, `ImportError`;
  `Bouncer::export_delta`, `export_snapshot`, `import`; builder `node` and
  `max_clock_skew`. Bans, lifts, offender records, and revocations merge in
  any order with hybrid logical clock stamps; a revocation on one node stops
  running requests on the others.
- Escalation (`EscalationPolicy`, builder `escalation`): enough banned
  children of a prefix ban the parent and fold the children, never across an
  allow-list entry, a trusted proxy, or a shared address.
- Offender memory with decay (`DurationPolicy::half_life`): a returning
  offender's next ban is longer, forgotten over time.
- Shared-address detection: an address with many sessions or accounts is
  treated as a NAT; automation bans identities and throttles the address
  (`StrikeOutcome::Throttled`).
- Lane and tenant budgets: `Budgets::lane_rate`, `tenant_rate`,
  `tenant_plan`, `tenant_in_flight`; `Ticket::bind_lane`; `LaneClass`.
  Identity throttles on sessions, accounts, tenants, and fingerprints.
- Posture: `Bouncer::set_posture` and `posture`; builder
  `strict_budget_divisor` and `strict_revokes_unauthenticated`.
- Administration: `Bouncer::explain` (`Explanation`, `OffenderRecord`,
  `BudgetState`, `StrikeState`), `list` (`Filter`, `Page`, `Listing`,
  `BanRecord`), `replace_allow`, `health` (`Health`, `MaintainerState`).
- `metrics` feature: `Bouncer::metrics` and `MetricsSnapshot`, per-shard
  counters; the checkpoint fast path stays one load.
- `Bouncer::datagram` and `DatagramVerdict` for UDP.
- Signals `bouncer.budget.refused`, `bouncer.posture.changed`,
  `bouncer.persist.wall_jump`; reasons `LOCKDOWN` and `BUDGET`; ban expiry,
  eviction, and unresolved proxy hops now report.
- `docs/ARCHITECTURE.md`.
- Tests: persistence (with a kill test), sharing, escalation, administration,
  posture, edge cases; fuzz targets `snapshot_decode`, `journal_replay`,
  `delta_decode`.

### Changed

- `Budgets` is no longer `Copy` (it holds tenant plans).
- Events take their wall time from the bouncer's clock.
- A merged ban keeps the later issue time.
- An automated ban that a wider, longer ban already covers is not stored.

### Dependencies

- `better-bucket` 1.1 (default features off) for tenant token buckets.

---

## [0.4.0] - 2026-10-23

In-flight revocation, wipe, replace, eject, strikes, budgets, and events.

### Added

- `Bouncer::revoke` and `Bouncer::apply` with `Directive`, `Action`,
  `BanKeys`, `Applied`, `Target`, `RevokeMode`, `Revocation`, and the public
  `RevocationEpoch` (injectable with `BouncerBuilder::epoch`). Revoking a
  connection, request, session, account, tenant, source prefix, or
  fingerprint denies every running ticket that carries it at its next
  checkpoint; a check that begins after `revoke` returns cannot miss it.
- `Ticket::before_commit`, `is_cancelled`, `bind_fingerprint`,
  `bind_session`, `bind_account`, `bind_tenant`, `strike`, `into_tag`,
  `deny_and_eject`, `deny_and_eject_with`.
- Tags for transports: `Bouncer::request(tag, id)`, `Bouncer::egress(tag)`
  (the check before every socket write), `Bouncer::release(tag)`.
- `Collected`, the zeroizing response buffer, wiped through crypt-io's
  volatile writes and never reallocated in place; `DenialFormat`,
  `NoFormat`, `FormatError`, `Ejector`, `CloseKind`, `Ejected`,
  `DenialTable`.
- Strikes: `StrikeKind`, `StrikeOutcome`, `StrikeRules`, `Enforcement`,
  `Mode`, `Posture`. Local thresholds observe by default; a decoy touch is
  definitive.
- Door budgets: `Budgets` and `Rate` (rate per client and prefix through
  rate-net's GCRA, concurrency per client and prefix, throttles); trusted
  proxies and budget-exempt sources are not charged.
- Events: `EventSink`, `NoSink`, `Event`, `SignalId`, `Category`,
  `Subject`, `GENERATOR`, and the `signals` catalog; every action reports.
- Maintenance: `Bouncer::maintain`, `MaintenanceReport`, the parked
  maintainer thread (`BouncerBuilder::maintainer`), eject-now sweeps,
  checks on idle tickets (reported as `checkpoint.missing`), and cleanup of
  revocation entries no live ticket needs.
- Builder: `revocation_capacity`, `budgets`, `strikes`, `enforcement`,
  `denials`, `denial_format`, `event_sink`, `ejector`, `epoch`,
  `max_unchecked`, `maintainer`, `revocation_rate_limit`.
- `docs/INTEGRATION.md`: the checkpoint contract and how a transport, a
  pipeline, a protocol adapter, the gates, and the signal bridge wire in.
- Tests: revocation, wipe (with an inspecting allocator), a 10^8-checkpoint
  stress run, loom models L-1, L-4, L-5, L-6, and the `directive_sequence`
  fuzz target.

### Changed

- `Bouncer::new` turns on door budgets by default (20 per second, burst 40,
  and 64 concurrent per client).
- Receipts (`Revocation`, `Applied`, `Lifted`) are no longer `#[must_use]`.
- `docs/API.md`: `LowConfidence` removed (a low-confidence ban is applied as
  a throttle); budgets key IPv6 clients at /64 with a /48 prefix.

### Dependencies

- `rate-net` 2.0 (default features off) and `crypt-io` 1.2 (features
  `zeroize` and `mac-blake3` only).

---

## [0.3.0] - 2026-10-23

The core: keys, ban memory, the door, tickets, and the checkpoint.

### Added

- `Bouncer` with `new`, `builder`, `door`, `door_at`, `ban`, `lift`, `now`,
  and `capacity`; `BouncerBuilder` with ticket, shard, and ban capacities,
  automatic IPv4 and IPv6 lengths, the duration policy, the allow list,
  trusted proxies, a clock, and fixed seeds for tests.
- Keys: `Cidr` with a strict parser (at most 64 bytes, no zone ids, no
  leading zeros in IPv4 octets or the length, the byte position of the first
  error), `normalize` (IPv4-mapped IPv6 to IPv4; NAT64, Teredo, and 6to4 left
  alone), `prefix_of`, `ConnId`, `RequestId`, `AccountKey`, `TenantKey`, and
  the digests `SessionKey` and `FingerprintKey`, which compare in constant
  time and never print.
- Ban memory: bans by address (IPv6 clients at /64), prefix, session,
  account, tenant, fingerprint, and fingerprint within a prefix; timed by
  `DurationPolicy` (growing for repeat offenders, capped, with jitter) or
  permanent for the actors allowed to; never on allow-listed keys or trusted
  proxies; bounded, evicting only expired entries and timed bans from local
  heuristics. A lock-free table for the automatic lengths and identity keys,
  and a compiled multibit trie for administrator prefixes of any length.
- The door: trusted proxy hops, the `AllowList` (immune and budget-exempt
  entries), and ban memory, from the peer address alone. Every refusal is a
  `Refusal` value for logs; the peer sees the same close for every reason.
- Tickets: `Ticket::request`, `checkpoint` (one atomic load while nothing is
  revoked), `bind_client` for the real client behind a trusted proxy (PROXY
  protocol on the connection, forwarded headers per request), `tag`, and
  release on drop. A request whose connection is gone is denied; a request
  under a proxy hop is denied until its client is bound.
- `Verdict`, `Denial`, `DenialCode`, `Reference`, `Actor`, `ActorKind`,
  `Reason`, `Evidence`, `BouncerError`, `ConfigError`.
- Tests: edge cases and threat tests in `tests/door.rs`, property tests,
  a counting-allocator test showing the door, request, checkpoint, and
  `bind_client` paths do not allocate, loom models for the ticket free list
  and the ban table's sequence-locked slots, and a `cidr_parse` fuzz target.
- `benches/door.rs` and `examples/door_p99.rs`: the door with 1,000,000 bans
  and 10,000 administrator prefixes.

### Changed

- `docs/API.md`: `BanRecord.actor` is an `ActorKind`; `ActorKind` added;
  ticket tags are a cell index and a generation.

---

## [0.2.0] - 2026-10-22

The design lock: the full public API, the plan rewritten from the crate's
specification, and the move to the portfolio template. No functional code yet.

### Added

- `docs/API.md`: every public item of the crate with its tier, grade, version,
  cost target, errors, and examples: the door, tickets and checkpoints,
  in-flight revocation, `Collected` and wipe-replace-eject, ban memory and the
  allow list, directives, strikes (observe by default), budgets, events and the
  signal catalog, persistence, sharing across nodes, health, and the net-io
  hooks.

- `dev/PLAN.md`: the door (admission by address, prefix, fingerprint, session,
  and account), in-flight revocation through epoch-gated checkpoints,
  wipe-replace-eject, ban memory with prefix escalation, strikes, threats by
  attacker tier, what it does not cover, architecture, performance targets,
  ecosystem, open decisions, and the decision log.
- `dev/DIRECTIVES.md` and `dev/ROADMAP.md`.
- `deny.toml`, `.gitattributes`, `LICENSE-MIT`, `docs/release/v0.1.0.md`.
- Session revocations from gate-net, and tombstone, decoy, and binding
  signals as strikes (`dev/PLAN.md` section 4).

### Changed

- `dev/PLAN.md` rewritten from the specification: requirements, the
  enterprise and distributed design, threats with tests and costs, the full
  edge-case list, answers to every open decision, and decisions D-009 to
  D-035. Local heuristics now observe by default instead of banning.
- `dev/ROADMAP.md` follows the portfolio series: 0.3 core, 0.4 extended,
  0.5 feature complete, 0.6 optimisation, 0.7 hardening, 0.8 alpha, 0.9 beta.
- README: a Tier 1 quick start; the license list no longer uses dash
  entities.

- Edition 2024, MSRV 1.85, and `Apache-2.0 OR MIT` (was edition 2021, MSRV
  1.75, Apache-2.0 only).
- CI runs Linux, macOS, and Windows on stable and 1.85, plus `cargo audit`
  and `cargo deny`.
- The crate description now states the purpose: a connection gate with
  in-flight revocation, not a rate limiter.
- Planning documents moved into the committed `dev/` folder.

---

## [0.1.0] - 2026-05-12

### Added

- Initial repository scaffold: README, REPS specification stub, CI workflow,
  planning structure.

[Unreleased]: https://github.com/jamesgober/bouncer-io/compare/v0.12.0...HEAD
[0.12.0]: https://github.com/jamesgober/bouncer-io/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/jamesgober/bouncer-io/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/jamesgober/bouncer-io/compare/v0.9.3...v0.10.0
[0.9.3]: https://github.com/jamesgober/bouncer-io/compare/v0.9.2...v0.9.3
[0.9.2]: https://github.com/jamesgober/bouncer-io/compare/v0.9.1...v0.9.2
[0.9.1]: https://github.com/jamesgober/bouncer-io/compare/v0.9.0...v0.9.1
[0.9.0]: https://github.com/jamesgober/bouncer-io/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/jamesgober/bouncer-io/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/jamesgober/bouncer-io/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/jamesgober/bouncer-io/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/jamesgober/bouncer-io/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/jamesgober/bouncer-io/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/jamesgober/bouncer-io/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/jamesgober/bouncer-io/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/jamesgober/bouncer-io/releases/tag/v0.1.0
