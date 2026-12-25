# Offline Matcher Pipeline Specification

## Purpose

Separates read-only online fingerprint matching inference from arrival-order-invariant dataset construction, feature-weight calibration, anti-poisoning safeguards, and pairwise matcher training shared across offline batch runs and rolling-window online continuous learning.

## Requirements

### Requirement: Read-only matcher model embeds an authoritative fingerprint profile

The system SHALL support loading an immutable `MatcherModel` JSON artifact containing a complete `fingerprint.Profile`, calibrated floating-point feature weights, and pairwise classification parameters, and SHALL fail fast at startup if an explicit engine profile conflicts with the model's profile.

#### Scenario: Engine reuses embedded profile from loaded matcher

- **WHEN** an engine is initialized with a loaded `infer.Matcher` and no explicit `FingerprintProfile`
- **THEN** the engine uses the matcher's embedded `Profile` for both feature parsing and similarity matching

#### Scenario: Conflicting explicit profile and matcher profile fails startup

- **WHEN** an engine is initialized with both an explicit `FingerprintProfile` and an `infer.Matcher` whose feature definitions differ
- **THEN** `NewEngine` returns a configuration validation error

### Requirement: Offline matcher training resolves recovery outcomes and guards against missing hard negatives

The matcher training pipeline SHALL deduplicate replayed events by idempotency key, sort events canonically so pairing is independent of event arrival order, pair telemetry events by `(Owner, DeviceDigest, TokenDigest)`, turn uniquely linked `twin_split` recoveries into hard negative pairs, exclude observations marked `Probation: true` (as well as probation trajectories) from positive and stability samples, cap per-entity distinctiveness and sample-weight contributions, support baseline-anchor L2 regularization, and gate candidate models against either calibrated profile rules (offline cold start) or an active incumbent model over an entity-disjoint holdout split.

#### Scenario: Twin-split recovery becomes a negative pair without polluting stability trajectories

- **WHEN** the trainer processes a JSONL log where client B recovered device A and later triggered `twin_split`
- **THEN** `(A, B)` is labeled as a negative pair, B's post-recovery observations are excluded from A's same-device stability sequence, and `(B, B)` is never labeled as a negative pair

#### Scenario: Zero hard negatives triggers safe profile-rule fallback

- **WHEN** `otv-train matcher` runs on an event dataset containing valid same-credential sequences but zero `twin_split` negative pairs
- **THEN** the exported `MatcherModel` includes calibrated `FeatureWeights` while keeping pairwise learned classification disabled in favor of safe profile thresholds

#### Scenario: A training device has no independent validation evidence

- **WHEN** every labeled example belongs to the training partition
- **THEN** the CLI exports training-only calibrated rules with learned classification disabled. Both endpoints of optional weak negative pairs must share the same owner and partition.

#### Scenario: Out-of-order twin split before recover produces identical hard negative

- **WHEN** `BuildDataset` processes a stream where `twin_split` arrives before its corresponding `recover` event
- **THEN** `BuildDataset` links the pair identically to chronological arrival and emits `1` hard negative and `0` unlabeled recoveries

#### Scenario: Duplicate replay of identical recover event is deduplicated rather than flagged ambiguous

- **WHEN** `BuildDataset` receives an at-least-once duplicate copy of the exact same `recover` event alongside its `twin_split` event
- **THEN** `BuildDataset` deduplicates the replayed event and produces `1` hard negative and `0` ambiguous recoveries, while still flagging genuinely distinct conflicting `recover` payloads on the same credential as ambiguous

#### Scenario: Hyper-active single device cannot dominate fleet entropy or positive training loss

- **WHEN** a single `(Owner, DeviceDigest)` submits thousands of consecutive fingerprint reports alongside normal fleet devices
- **THEN** per-device distinctiveness capping prevents fleet Shannon entropy collapse while per-entity sample-weight capping bounds that device's total positive weight in `TrainMatcher`

### Requirement: Feature weights are calibrated from returning devices

`otv-train matcher` and `adaptive.Learner` SHALL calibrate feature weights only from observations made at least 24 hours after the device was first seen, taking the earliest of `FirstSeen` and the device's recorded events. A stability pair counts only when both observations qualify. Each `NetworkDigest` SHALL contribute at most 8 observations and 8 stability pairs. Matcher samples are not affected. `BuildDataset` applies these limits when `MinDeviceAge` and `MaxObservationsPerNetwork` are set.

#### Scenario: Device seen on a single day

- **WHEN** all observations of a device fall within 24 hours of its first appearance
- **THEN** none of them affects feature weights, however old they become

#### Scenario: Many devices return from one network

- **WHEN** several hundred devices sharing one `NetworkDigest` return after 24 hours with their credentials
- **THEN** at most 8 of their observations enter feature-weight calibration
