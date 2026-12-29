# Online Continuous Learning Specification

## Purpose

Defines the `adaptive` rolling-window continuous learning runtime around four strict state boundaries (`Decision`, `RiskEntityLink`, `RiskFeedbackEntry`, `ModelSnapshot`), an explicit **Evidence Retention & Loss-Taint Contract**, and a formal **Two-Regime Bounded-Memory Training Contract**:

1. **Complete-Evidence Regime** (no capacity overflow, no external feedback loss, and all events arriving within configured retention horizons): full offline replay, uninterrupted online continuous execution, and mid-stream `Checkpoint` recovery MUST be strictly sample-for-sample equivalent (identical `EventKey`, `TriggerEventKey`, `EntityKey`, `Kind`, `Label`, and `Weight`).
2. **Incomplete-Evidence Regime** (capacity eviction or external supervision drop): training sample count MAY decrease conservatively, while **label reversal (`0 -> 1` or `1 -> 0`), duplicate trigger consumption/weighting across bans, cross-tenant loss poisoning, and cross-split entity leakage are strictly forbidden**.

### Evidence Retention & Loss-Taint Contract

Window compression MUST preserve or conservatively account for four classes of evidence across `EntityLinkWindow = max(RiskFeedbackWindow + TriggerWindow, RiskMaturity + TrainWindow + QuarantineWindow)` (`72h05m` by default):

- **Trigger Candidate Evidence**: A `DecisionEvent` remains eligible as a trigger candidate while resident in `triggerDecisions`, `decisionReservoir`, a parent `RiskFeedbackEntry.Candidates`, or the bounded `O(MaxFeedbackEvents)` `overflowCandidates` pool. Whenever a `DecisionEvent` drops to zero resident references before `EntityLinkWindow` expires, the learner MUST keep its timestamp and scoped identifiers in a bounded history. A triggerless ban MUST copy the latest matching timestamp on arrival and expose it through tenant-and-identifier-scoped `ScopedCandidateLosses`. History overwritten before the ban arrives MUST count as missing. This way neither an already-resident ban nor a future delayed ban can silently fall back to an older candidate and reverse labels.
- **Trigger-Consuming Ban Evidence**: Whenever a triggerless `BanEvent` (`Trigger == nil`) is evicted by feedback-ring capacity overflow, the learner MUST record its timestamp in tenant-and-identifier-scoped `ScopedTriggerLosses`, and `train.BuildRiskDataset` MUST propagate trigger ambiguity transitively across eligible fallback candidates so multi-hop partial-identifier chains never flip labels.
- **Supervision Quarantine & Lift Evidence**: External feedback drops (`FeedbackLosses`), overflow-evicted bans (`BanLosses`), and overflow-evicted lifts (`LiftLosses`) MUST exclude potentially mislabeled clean decisions and unlifted bans across bidirectional quarantine and lift horizons.
- **Entity Co-Occurrence Graph Evidence**: Both offline rolling evaluation (`RiskDatasetOptions.EntityLinkWindow`) and online rolling windows MUST observe strong-identifier co-occurrence edges from `DecisionEvent`s and `BanEvent`s over the identical `[ReferenceTime - EntityLinkWindow, ReferenceTime]` horizon, merging overlapping lifetimes dynamically without fixed wall-clock `Truncate` boundaries (including out-of-order observations bridging two previously disjoint intervals) and excluding entire connected components touching any capacity-evicted edge via sparse, resize-safe `RiskLinkLosses`.

## Requirements

### Requirement: Exclusive 1-to-1 trigger ownership holds across time-window boundaries, delayed bans, and capacity evictions without label reversal or cross-tenant poisoning

`train.BuildRiskDataset` SHALL assign each trigger at most once, in canonical event order, before checking policy lifts or positive-sample expiry. `adaptive.Learner` SHALL retain evidence across `max(RiskFeedbackWindow + TriggerWindow, RiskMaturity + TrainWindow + QuarantineWindow)` (`72h05m` by default).

Each triggerless ban SHALL retain up to `min(32, MaxFeedbackEvents)` of its most recent matching decisions by `(Time, EventKey)`. When a raw buffer rotates, a matching decision outside a local top K SHALL compete for the shared overflow pool, bounded at `min(MaxFeedbackEvents, 4096)` unique requests. Only matching identifiers and time windows matter. Counts of other bans on one identifier cannot determine which requests are needed.

Training SHALL determine the visibility of a decision independently of the timestamp of any ban holding it. A decision outside the clean reservoir SHALL enter pairing only if it matches a visible ban. Candidate identities SHALL be deduplicated across all containers.

The trainer SHALL index available requests by owner and identifier in canonical order. When loss evidence exists, it SHALL compare the observed pairing with conservative bounds on availability after missing bans and missing requests. An uncertain assignment MUST NOT be treated as a definite consumption in all subsequent pairings. This applies across chains of different identifiers. The complete-evidence path SHALL avoid building a separate list of all eligible decisions per ban.

#### Scenario: An uncertain claim on a shared request changes the next ban's preferred trigger

- **WHEN** a lost subject-only request leaves a subject ban competing for a device-and-subject request also needed by a later device ban
- **THEN** a device-only fallback whose ownership depends on that competition stays out of training for either orientation of the false-positive lift

#### Scenario: An observation is lost before reaching the training window

- **WHEN** the channel drops a decision but delivers a later ban
- **THEN** the learner retains scoped candidate loss and entity evidence or withholds affected samples for the owner's incomplete history, including after checkpoint recovery

#### Scenario: A future ban holds the last copy of a past request

- **WHEN** that request matches a visible delayed ban at the reference time
- **THEN** the trainer sees the request and excludes the future ban until its own timestamp

#### Scenario: Earlier false-positive-lifted ban aging past 72h never lets a subsequent triggerless ban reuse its trigger at 72h02m

- **WHEN** under default configuration request `D` (`T0`) is paired with `B1` (`T0 + 1m`), `B1` is confirmed false positive (`T0 + 2m`), and triggerless `B2` (`T0 + 3m`) occurs on the same device
- **THEN** at `T0 + 1h` all three execution paths emit `1` false-positive-lift negative (`y = 0`) and `0` positives, and at `T0 + 72h02m` (`B1` past `72h`, `B2` within `72h`) all three execution paths emit `0` positives and `0` negatives (`1` unpaired ban) without flipping `D` to `y = 1`

#### Scenario: Delayed ban arriving after short-term trigger ring rotation never steals an earlier false-positive-lifted trigger

- **WHEN** `d_fp` (`0s`, `{device, subject}`) is paired with a confirmed false-positive ban `b_fp` (`30s`, `subject`), denied request `d_true` (`10s`, `device`) rotates out of the 4,096-slot `triggerDecisions` ring under normal traffic, and delayed malicious ban `b_mal` (`20s`, `device`) arrives 40 seconds later
- **THEN** `ScopedCandidateLosses` marks `b_mal`'s fallback to `d_fp` ambiguous (`LossTaintedBans >= 1`, `0` positives) and never relabels `d_fp` from `y = 0` to `y = 1`

#### Scenario: Capacity overflow evicting an earlier trigger-consuming ban blocks direct and multi-hop transitive label reversals without poisoning unrelated tenants

- **WHEN** an earlier triggerless ban is evicted by feedback-ring overflow (including across multi-hop partial-identifier chains `{device, subject}` and `{subject, session}`), or a single noisy device on `tenant_a` overflows its 32-slot candidate list and rotates out of `triggerDecisions`
- **THEN** `BuildRiskDataset` blocks both `0 -> 1` and `1 -> 0` label reversals on affected entities while keeping `0` `LossTaintedBans` on unrelated entities and unrelated tenants (`tenant_b`)

#### Scenario: Concurrent bans exceeding 32 on the same entity retain all distinct trigger pairs across background traffic and 48h reservoir expiry

- **WHEN** `33` allowed `DecisionEvent`s and `33` triggerless `BanEvent`s occur on the same device within `TriggerWindow` in any arrival order, followed by `4,096` unrelated background requests, and `Step` runs at `T0 + 1h` and `T0 + 49h`
- **THEN** offline replay, continuous online execution, and checkpoint-restored execution all emit `33` positive samples (`0` unpaired bans) while keeping each `RiskFeedbackEntry.Candidates` bounded at `<= 32` and `OverflowCandidates` bounded in `O(MaxFeedbackEvents)` space

#### Scenario: Partially overlapping bans arrive in reverse order

- **WHEN** a device ban arrives before 32 earlier subject bans, each of which consumes a more recent decision on that device, and an older decision was confirmed as a false positive
- **THEN** at 49h the device ban pairs with the remaining device-only decision on both continuous and resumed learners. If overflow removes that evidence, the learner SHALL exclude ambiguous pairings and SHALL NOT relabel the corrected decision as malicious.

#### Scenario: A single feedback slot changes owners

- **WHEN** a later ban is evicted by an earlier ban on the same device
- **THEN** the survivor independently keeps the latest eligible trigger, including a denied decision outside the clean sample reservoir

### Requirement: Bidirectional and trigger-horizon supervision loss quarantine protects clean decisions and unlifted bans

Each `RiskFeedbackEntry` SHALL detach `activeBanIndex` hooks immediately upon expiry or eviction, record overflow timestamps across separated `BanLosses`, `LiftLosses`, `ScopedTriggerLosses`, and `ScopedCandidateLosses` structures using conservative minimum-gap coalescing, exclude unlifted bans overlapping `FeedbackLosses` or `LiftLosses` from `y = 1`, and exclude allowed decisions from `y = 0` whenever `[T_dec - QuarantineWindow, T_dec + max(QuarantineWindow, MinMaturity, TriggerWindow)]` overlaps `FeedbackLosses` or `BanLosses`.

Losses of bans SHALL use owner and identifier. Losses of lifts SHALL use the ban scope and entity ID. A site-scoped lift may have a different telemetry owner than its ban. Losses explicitly supplied as unscoped intervals remain global. The aggregate `FeedbackLosses` view is diagnostic. Exact replay of an online risk window uses `ExportRiskDatasetOptions`.

Each internal loss table SHALL retain up to 16,384 exact keys per namespace, with up to eight intervals per key. Additional keys coalesce into at most 32 intervals within their own namespace. Existing exact keys remain until expiry. Restoring a checkpoint SHALL preserve this behavior independently of map iteration order. Hash collisions in link loss storage SHALL retain separate owner intervals and verify the full hash whenever available.

A learner tracks at most 65,536 active risk namespaces, counting both owners and distinct ban scopes. The learner SHALL validate the payload before reserving an event key and deduplicate before admitting namespaces. A ban requiring two new namespaces SHALL acquire both slots together. If capacity is insufficient, the learner increments `UntrackedRiskEvents` once per event key in the deduplication window and preserves quarantine evidence for an existing owner. When slots become available, newly admitted namespaces collect observations but withhold affected samples until the missing portion of history has expired. These time bounds SHALL survive restart. A checkpoint with more than 65,536 risk namespaces SHALL be rejected.

#### Scenario: External feedback loss at T0 backward-quarantines an allowed decision arriving within QuarantineWindow at T0 + 1h

- **WHEN** a `BanEvent` at `T0` is dropped with `RecordFeedbackLoss([T0, T0])` and an allowed `DecisionEvent` on the same device arrives at `T0 + 1h`
- **THEN** once mature at `T0 + 26h`, the decision is excluded as `LossTaintedDecisions == 1` (`0` benign negatives), preventing emission of a false negative where offline replay quarantined the decision

#### Scenario: TriggerWindow wider than QuarantineWindow taints evicted trigger decisions

- **WHEN** `TriggerWindow` (`5m`) exceeds `QuarantineWindow` (`1m`) and `RiskMaturity` (`1m`), request `D` (`T0`) triggers a `BanEvent` at `T0 + 2m`, and that `BanEvent` is evicted by capacity overflow
- **THEN** `D` is excluded as `LossTaintedDecisions == 1` (`0` benign negatives) at `T0 + 4m`

### Requirement: Strong-identifier co-occurrence links share a unified offline/online EntityLinkWindow with sliding-interval merging and sparse resize-safe loss encoding

Both `train.BuildRiskDataset` (via `EntityLinkWindow`) and `adaptive.Learner` SHALL observe multi-strong-identifier co-occurrence edges (`subject`, `device`, `session`, custom strong IDs—excluding shared `ip`) from both `DecisionEvent`s and `BanEvent`s over the unified `[ReferenceTime - EntityLinkWindow, ReferenceTime]` horizon as pure `train.RiskEntityLink` graph data.

`identityLinkTable` SHALL merge observations of the same canonical strong-ID tuple whenever their retention intervals overlap (without fixed epoch `Truncate` bucket splits, and coalescing two previously disjoint intervals when an out-of-order intermediate observation bridges them). Capacity evictions SHALL record endpoint exclusions in `train.RiskLinkLosses`, which SHALL serialize only non-empty slots in `Checkpoint` JSON, compact expired slots once `ReferenceTime > Until`, and project active slots safely across `MaxDecisionEvents` capacity changes on `Checkpoint` restore.

#### Scenario: Evicted or time-expired bridging BanEvent preserves unified EntityLinkWindow parity across 55h, 72h05m, and 73h

- **WHEN** `D_dev` (`device` only) and `D_subj` (`subject` only) at `T0 + 30h` are connected solely by a `BanEvent` carrying `{device, subject}` at `T0`
- **THEN** offline replay, continuous online execution, and checkpoint-restored execution maintain exact sample-for-sample parity and zero cross-split entity leakage throughout `[T0, T0 + 72h05m]` and expire the `T0` link identically at `T0 + 73h`

#### Scenario: Observations straddling a wall-clock retention multiple or bridged out of order never self-evict

- **WHEN** an entity is observed two minutes apart across a multiple of `72h05m` alongside `limit - 1` other unique entities, or observations arrive out of order at `0h`, `100h`, and `50h`
- **THEN** overlapping lifetimes coalesce into one active interval without self-eviction or false `RiskLinkLosses` taint

#### Scenario: The last bridge between two components is lost and restored under a resized configuration

- **WHEN** bounded link storage evicts a device-to-subject bridge before it expires and the `Checkpoint` is restored under either a smaller or larger `MaxDecisionEvents` capacity
- **THEN** `RiskLinkLosses` serializes sparsely, re-projects onto the new table size without dropping active taint, and excludes every connected component touching a lost endpoint (including IP-only bans paired with a known device) until `Until` expires

### Requirement: Stratified decision buckets, deduplication rings, and model blocklist synchronization demote blocked training anchors

The learner SHALL restore the seen-key FIFO and sample ordinals exactly for unchanged layouts. If a capacity change invalidates the bucket IDs or limits, or if bucket IDs repeat, it SHALL resample by event time under the current layout. A discarded request SHALL be counted as lost only if no copy remains after restoring the other containers. Version 2 checkpoints include loss namespaces and owner-specific collision data. Version 1 checkpoints SHALL be rejected because they lack the scope information needed for safe recovery.

Standalone publication SHALL commit only on callback success. Attached learners SHALL use `ModelsAndBlockedDigests()` to read one model and blocklist generation. A blocked training anchor falls back to the unblocked cold baseline, then to the unblocked serving incumbent. Without either, only the affected training cycle pauses with `no_unblocked_anchor` until an eligible prior is available.

#### Scenario: Concurrent BlockModelDigest or post-Attach rollback demotes both active serving models and L2 training anchors

- **WHEN** an attached or checkpoint-restored `Learner` was seeded with model `A` as both active model and L2 regularization anchor, and `A.Digest()` is subsequently blocklisted via `RollbackModels` or `BlockModelDigest`
- **THEN** `A` is evicted from serving and removed from regularization. Live training and checkpoint recovery select the same unblocked prior, even when the blocked digest belongs to the cold model itself.

#### Scenario: Full 65,536-key deduplication ring round-trips verbatim across Checkpoint save and restore

- **WHEN** `seenSet` wraps past `65,536` keys while an older event `E0` remains resident in the window, a `Checkpoint` is saved and restored, and duplicate deliveries arrive post-restart
- **THEN** continuous and checkpoint-restored learners maintain identical `SeenKeys` membership, `DuplicateEvents` counts, and training datasets
