# subject-trust-history Specification

## Purpose
Keep verified account trust consistent with existing ban history across request evaluation, account recovery and storage backends.

## Requirements

### Requirement: A verified subject has one digest and owner-scoped history

Request identification, account recovery and trust evaluation SHALL use the same digest of the verified subject for a given secret. The history owner SHALL be the tenant when present and the normalized site including its explicit port otherwise.

#### Scenario: A short ban expires naturally

- **WHEN** a verified subject's ban expires while its seven-day history remains and the request has no other veto
- **THEN** the request is allowed with no active hits, a trust score of zero, `TrustNone` and the reason `recent_ban_history`

#### Scenario: The same account visits another site in its tenant

- **WHEN** the subject has recent history on one site and visits another site belonging to the same tenant
- **THEN** that history still vetoes positive trust

#### Scenario: Account recovery uses the same subject identity

- **WHEN** a verified subject has a linked device and presents its matching fingerprint on another site in the same tenant without a cookie, restore token or network match
- **THEN** the account link recovers that device only for the same subject and tenant

#### Scenario: Unrelated identities remain independent

- **WHEN** another subject in the same owner, the same subject in another tenant, or the same subject at another tenantless site has no history of its own
- **THEN** its ordinary trust assessment is unaffected

#### Scenario: History is removed or expires

- **WHEN** an active ban is lifted explicitly or the seven-day history of a single ban expires
- **THEN** that ban no longer vetoes trust for an otherwise clean verified subject
