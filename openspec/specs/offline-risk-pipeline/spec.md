# Offline Risk Pipeline Specification

## Purpose

Provides read-only advisory entity risk scoring and conservative, arrival-order-invariant risk model training from `decision`, `ban`, and `lift` telemetry events shared across offline batch training and rolling-window online continuous learning.

## Requirements

### Requirement: Read-only risk scorer validates feature-space version and preserves advisory semantics

The `infer` package SHALL provide an immutable `RiskScorer` loaded from a `RiskModel` JSON artifact with an explicit feature-space version identifier, falling back to upward-only heuristic weights when `Learned` is `false`, and `Engine.Evaluate` SHALL attach advisory risk scores without auto-banning or granting trust.

#### Scenario: Mismatched risk feature-space version fails model loading

- **WHEN** `infer.NewRiskScorer` is called with a `RiskModel` carrying an unsupported `FeatureSpace` version
- **THEN** `NewRiskScorer` returns a validation error

#### Scenario: Advisory risk score does not alter allow or trust verdicts

- **WHEN** `Engine.Evaluate` runs with a configured `infer.RiskScorer` on an unbanned request with elevated anomaly signals
- **THEN** `Decision.RiskScore` reflects the elevated risk probability while `Decision.Allowed` remains `true`

### Requirement: Offline risk trainer unifies connected strong-identifier entities before labeling and applies conservative ban/lift pairing

The risk training pipeline SHALL deduplicate replayed events by idempotency key, unify co-occurring strong identifiers (`subject`, `device`, `session`, custom strong IDs—excluding shared `ip`) into canonical connected-entity keys before generating positive or negative samples, resolve `decision`, `ban`, and `lift` events independent of arrival order with 1-to-1 trigger pairing within `TriggerWindow`, quarantine the surrounding `QuarantineWindow` from benign negatives (including via older quarantine-only bans when `PositiveWindow` is set), exclude immature or feedback-drop-tainted decisions when configured, cap per-entity clean-decision weight, support anchor-model L2 regularization with monotonic non-negative weights (`w >= 0`), and gate candidate models over an entity-disjoint holdout split.

#### Scenario: Pre-ban exploratory request hours before ban is excluded from both positive and negative labels

- **WHEN** an entity makes a clean request 6 hours before a ban and later triggers a ban within a 5-minute trigger window
- **THEN** only the immediate trigger observation is labeled positive (`y=1`), while the 6-hour-earlier request is quarantined rather than labeled malicious or benign

#### Scenario: Policy lift neutralizes ban without generating benign negative label

- **WHEN** a `ban` event is followed by a `lift` event with `FalsePositive: false`
- **THEN** the trainer excludes that ban from positive samples and does not emit a negative (`y=0`) sample for it

#### Scenario: External feedback labels offline samples

- **WHEN** `otv-train risk` or `adaptive.BuildRiskDataset` reads a clean `decision` followed by a `false_negative` `feedback` event on the same device
- **THEN** the feedback yields a positive sample and the clean decision is quarantined, as in online training

#### Scenario: Ban and external feedback share one trigger decision

- **WHEN** a triggerless `ban` and `feedback` events without features resolve to the same `decision`
- **THEN** that trigger yields one sample. A ban, lift or feedback verdict outranks a challenge outcome. Otherwise the later verdict decides the label, where a false-positive lift counts from the time of the lift, and the heavier sample stays if the labels agree

#### Scenario: Training succeeds but the holdout fails

- **WHEN** a candidate lacks an independent validation class or fails the holdout gate
- **THEN** the CLI exports the default risk prior. The inference runtime rejects model weights below zero.

#### Scenario: Same user and device across pre-login decisions, logged-in decisions, and ban triggers never leak across train and validation splits

- **WHEN** an entity generates clean `decision` events carrying `DeviceDigest: d` (with or without `subject: s`) and a `ban` event carrying `Identifiers: [subject: s, device: d]`
- **THEN** `BuildRiskDataset` assigns the exact same canonical `EntityKey` to all samples of that entity so `SplitRiskDatasetByEntity` places every positive and negative sample of that entity strictly into either the training split or the validation split
