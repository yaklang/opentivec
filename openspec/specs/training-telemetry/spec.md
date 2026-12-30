# Training Telemetry Specification

## Purpose

Defines a privacy-preserving, runtime-independent telemetry event contract and non-blocking transport channel that link fingerprint observations, self-describing probation status, recovery candidate pairs, twin-split outcomes, point-in-time risk decisions, bans, and explicit lift reasons for reproducible offline and online continuous training.

## Requirements

### Requirement: Telemetry events record digested credential trajectories without raw secrets

The system SHALL emit structured JSON-serializable telemetry events (`finger`, `recover`, and `twin_split`) with an optional idempotency identifier (`ID`), scoped by `Owner` using truncated digests (`DeviceDigest` and `TokenDigest`), recording whether a `finger` observation occurred while the credential was under active recovery probation (`Probation`), and MUST NOT include raw cookies, raw tokens, or raw user identifiers.

#### Scenario: Finger report emits credential-scoped observation event with probation status

- **WHEN** a client submits a valid fingerprint report under an active recovery-probation credential
- **THEN** the system emits a `finger` event containing a non-empty `ID`, `Owner`, `DeviceDigest`, `TokenDigest`, identity `Source`, `Probation` set to `true`, scoped `Features`, `Churn` count, the device's issue time as `FirstSeen`, and a `NetworkDigest` of the client's /24 (IPv4) or /48 (IPv6) network

#### Scenario: Post-probation or fresh finger report records non-probation status

- **WHEN** a client submits a valid fingerprint report under a fresh credential or a credential whose probation window expired without conflict
- **THEN** the emitted `finger` event records `Probation` as `false`

### Requirement: Recovery telemetry preserves pre-recovery candidate and current feature pairs

The system SHALL record both the matched baseline `Candidate` features and the incoming `Current` features together with the newly issued `TokenDigest` whenever a device identity is recovered by fingerprint.

#### Scenario: Recovery followed by twin split links exact mismatched pair

- **WHEN** client B recovers device A's identity and is later split into a new device identity upon twin detection
- **THEN** the emitted `twin_split` event's `OldDeviceDigest` and `OldTokenDigest` match the prior `recover` event's `DeviceDigest` and `TokenDigest`, preserving `(Candidate, Current)` as the true cross-device pair

#### Scenario: Anchor-view recovery marks view and stays out of hard-negative training pairs

- **WHEN** recovery matches a preserved pre-ban anchor (`RecoverMatch.View == "anchor"`)
- **THEN** the emitted `recover` event sets `View` to `"anchor"`, and offline dataset construction excludes that recovery from `PairHardNegative` extraction while continuing to treat the recovered credential's probation observations as non-clean

### Requirement: Telemetry captures point-in-time risk decisions, bans, and explicit lift reasons without raw identifiers

The system SHALL support `decision`, `ban`, and `lift` telemetry events containing digested identifiers, point-in-time `RiskFeatures`, ban `Scope`/`EntityID`, and explicit `FalsePositive` lift classification, and MUST NOT persist raw IP addresses, raw tokens, or raw user identifiers.

#### Scenario: Routine operational lift records non-false-positive status

- **WHEN** an operator calls `LiftEntity` without marking the lift as a confirmed false positive
- **THEN** the emitted `lift` event sets `FalsePositive` to `false` so offline and online training do not mislabel the lifted ban as benign behavior

#### Scenario: Confirmed false-positive lift records corrective flag

- **WHEN** an operator calls `LiftEntityWithReason` with `falsePositive` set to `true`
- **THEN** the emitted `lift` event sets `FalsePositive` to `true` and records the lift `Scope`, `EntityID`, and `Reason`

#### Scenario: A decision issues a replacement credential

- **WHEN** evaluating a request splits the presented credential
- **THEN** the decision's device and token digests describe the same incoming credential as its identifiers, and the split event carries the replacement identity

### Requirement: Non-blocking asynchronous telemetry channel prioritizes feedback and records loss intervals

The `telemetry` package SHALL provide a bounded non-blocking `ChannelSink` (and fan-out `MultiSink`) that never blocks `Engine` request handling when consumers lag, prioritizes supervision feedback events (`recover`, `twin_split`, `ban`, `lift`) ahead of high-volume observation events (`finger`, `decision`), and records per-kind drop counts plus bounded `[Start, End]` drop timestamps whenever events are discarded.

#### Scenario: Saturated consumer drops events without blocking caller and records drop window

- **WHEN** a `ChannelSink` buffer is full and `Emit` is called concurrently from request goroutines
- **THEN** `Emit` returns immediately without blocking, increments the per-kind dropped counter, and records the dropped event timestamp inside the corresponding observation or feedback loss interval. Only dropped `ban`, `lift` and `feedback` events are also recorded in the risk feedback loss interval

#### Scenario: Flush and close under continuous feedback

- **WHEN** feedback continues arriving while the consumer processes a flush request
- **THEN** the worker drains both lanes up to the buffered counts at that point. Later arrivals do not delay the flush. After close and all in-flight producers return, each emitted event has been delivered or accounted for as dropped.

#### Scenario: Bounded close with a blocked consumer

- **WHEN** the context given to `CloseContext` is done before the consumer has drained the buffers
- **THEN** `CloseContext` cancels the context passed to the consumer, returns the context error without waiting for the consumer, and counts undelivered events as dropped with their loss intervals. Pending and later `Flush` calls return an error without waiting for the consumer. `Close` keeps waiting for a full drain
