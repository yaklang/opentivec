# Request and Report Collection Specification

## Purpose

Decouples server-side HTTP/transport observation and browser probe report parsing from online identification and vector feature extraction so collection and vector encoding work independently of live HTTP runtimes.

## Requirements

### Requirement: Standalone collection distinguishes server request observations from browser probe reports

The `collect` package SHALL provide pure functions to extract normalized server-side request metadata (`ObserveRequest`) and parse browser collector reports (`ParseReport`) without requiring an `Engine` or `Store` instance.

#### Scenario: Finger and abnormal reports parse independently of online engine

- **WHEN** `ParseReport` processes a valid JSON `finger` or `abnormal` report using a `fingerprint.Profile` and scope string
- **THEN** it returns structured scoped `Features` with `RestoreToken` or a validated signal name and detail map without accessing storage

#### Scenario: WebRTC report carries an address and features

- **WHEN** `ParseReport` processes a JSON `webrtc` report
- **THEN** it returns the normalized IP address and the scoped `Features`, if any, or HTTP 400 when the address is not a plain IP address, and leaves the comparisons to `Engine.ReportWebRTCAddress` and `Engine.LinkMachine`

### Requirement: Different browsers on one machine are linked by a hint only

`Engine.LinkMachine` (and `Engine.LinkMachines`) SHALL return other device identities, and send `possible_same_machine` to `SignalHandler`, when those identities reported the same STUN address (/64 for IPv6) within seven days and `fingerprint.SameMachine` (or, under the unmodified default browser profile, same-screen `fingerprint.SameMachineBuild`) accepts all of them mutually. `SameMachine` requires equal `pf`, `tz`, `sc` and `pr`, a readable `sr` on both sides, and `m.Same` when `sr` is equal (ignoring `sa`, which the Dock changes, and `tp`, which Firefox may round). When `Engine` uses the unmodified default 26-feature browser profile without a learned matcher or custom `FingerprintMatcher`, `LinkMachines` MAY also accept same-engine browser shells via `fingerprint.SameMachineBuild` (same `pf`/`tz`/`sr`/`gl`, readable `sc`/`pr` on both sides, zero contradictions across `gx`/`ft`/`hc`/`wg`/`sv`/`to`/`cd`/`tp`/`pt`; on matching `sc`/`pr`, at least 5 equal hardware features and at least 1 equal `cv`/`au`/`gp`/`mc`; across different monitors or scales, zero contradictions on `gp`/`mc` as well, at least 6 equal hardware features, and an explicit `cv` or `au` rendering anchor) and append compatible layers in order — same-screen `SameMachineBuild`, `fingerprint.SameHardware` (same `sr` and `pf`, at least 7 equal stable features, zero contradictions across readable hardware, audio `au`, and `wg`/`sv`/`tp`/`pt`, and at least one equal `cv`/`au` tolerating `cv` drift only when `pr` changed and `au` explicitly matches), and cross-screen `SameMachineBuild` — after standard `SameMachine` matches, provided each appended layer is compatible with all earlier matched sightings and mutually compatible within itself (conflicting candidates in a later layer are dropped without discarding valid stronger layers). The comparison uses what each identity last reported from that address. `LinkMachine` MUST NOT merge identities, spread bans, or change stored fingerprints, churn, recovery, trust, risk or `Decision.Signals`. Shared, private, busy and carrier-grade NAT addresses MUST be skipped.

#### Scenario: Second browser behind another web exit

- **WHEN** Chrome and Safari on one laptop report the same STUN address, platform, time zone, screen and pixel ratio
- **THEN** the later one is linked to the earlier identity and keeps its own

#### Scenario: Same browser on two machines

- **WHEN** both identities name the same browser vendor and their fingerprints do not match
- **THEN** there is no link

#### Scenario: Several machines fit

- **WHEN** the identities that fit the visitor cannot all be one machine, or 64 or more identities used the address
- **THEN** there is no link

### Requirement: Features that many genuine browsers lack do not count against a visitor

`fingerprint.Optional` features SHALL take part in fingerprint comparison, but SHALL NOT affect the missing-feature rate or `EVec128`.

#### Scenario: Browser without WebGPU and User-Agent Client Hints

- **WHEN** a browser reports every default feature except `wg` and `sv`
- **THEN** its missing-feature rate is 0 and its `EVec128` equals the one extracted with both features present

#### Scenario: Only optional features

- **WHEN** a browser reports nothing but `wg` or `sv`
- **THEN** its missing-feature rate and `EVec128` equal those of a visitor without any features

### Requirement: A TLS client that is not the claimed browser is advisory

The engine SHALL emit `tls_client_mismatch` when the JA4 fingerprint of a connection does not carry the cipher suites of the desktop Chrome or Edge that the User-Agent names. The signal MUST NOT veto trust or change the risk score, because antivirus software, company proxies and browser policies cause it for ordinary visitors. `tls_mismatch` takes precedence. HTTP/3 connections, phones and malformed fingerprints MUST be skipped.

#### Scenario: Decrypted connection

- **WHEN** a desktop Chrome User-Agent of a known release arrives with other cipher suites
- **THEN** `Decision.Signals` contains `tls_client_mismatch`, and trust and risk equal those of the genuine browser

#### Scenario: Release newer than the known ones

- **WHEN** the User-Agent names a newer release and the HTTP/2 fingerprint is missing, malformed or has Chromium's window
- **THEN** the engine does not emit `tls_client_mismatch`

### Requirement: Entity vector extraction operates on pure observation structs without HTTP requests

The `vec` package SHALL extract `EVec64` and `EVec128` vectors from pure-data `collect` observation structs and entity state fields without requiring a `*http.Request` instance, preserving bit-exact Matryoshka prefix identity (`Extract128(in).To64() == Extract64(in)`).

#### Scenario: Offline vector extraction from deserialized observation

- **WHEN** `Extract64` and `Extract128` are invoked with a populated `collect.RequestObservation` and zero `*http.Request`
- **THEN** both functions return deterministic vectors where the leading 64 dimensions of `EVec128` equal `EVec64`
