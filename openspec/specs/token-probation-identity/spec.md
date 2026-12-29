# Token Probation Identity Specification

## Purpose

Distinguishes device identity from credential instances during cookie issuance and fingerprint recovery, preventing multi-recovery overwrites and protecting established baseline fingerprints during twin probation.

## Requirements

### Requirement: Device tokens carry unique credential instance and explicit issue time

The system SHALL encode a unique credential instance identifier (`TokenID`), an explicit `IssuedAt` timestamp, and an `ExpiresAt` timestamp inside each newly sealed device token, while continuing to accept unexpired legacy two-part tokens.

#### Scenario: Two recoveries in the same second receive distinct credential instances

- **WHEN** two clients recover the same device identity within the same Unix second
- **THEN** the system issues two distinct signed tokens with different `TokenID` values

#### Scenario: Changing configured device lifetime preserves token issue time

- **WHEN** a token sealed under a 30-day lifetime is later opened under a 29-day lifetime configuration
- **THEN** the opened token reports its original `IssuedAt` timestamp without a 24-hour shift

#### Scenario: Subdomain cookie upgrade preserves credential instance

- **WHEN** an existing host-scoped device token is re-sealed for a configured parent cookie domain
- **THEN** the re-sealed token retains the original `DeviceID`, `TokenID`, and `IssuedAt`

#### Scenario: Shared device first reports to a site with a matching flagged device

- **WHEN** a parent domain token whose device has no fingerprint under the site's owner arrives with a fingerprint that recovers a flagged device of that site
- **THEN** the site issues the recovered identity in a host-only cookie and leaves the parent domain cookie unchanged
- **AND** the recovered identity takes over active bans of the shared device on that site

#### Scenario: Recovery of a shared device cannot be registered

- **WHEN** the store rejects the recovery credential for a parent domain token that matches a flagged device of the site
- **THEN** no credential is issued and the shared device takes over the active bans of the flagged device on that site

#### Scenario: Shared device without a fingerprint on the site

- **WHEN** a request carries a parent domain token whose device has no fingerprint under the site's owner
- **THEN** the decision omits the issuance time and the age of the token earns no trust on that site

### Requirement: Multi-recovery probation isolates and splits conflicting credential instances

The system SHALL track recovery probation per credential instance on a device rather than overwriting a single slot, splitting a recovered credential whenever an older non-probation credential reappears or multiple distinct recovery credentials contend for the same device.

#### Scenario: Older original credential invalidates all subsequent recovery credentials

- **WHEN** device A is recovered consecutively by clients B and C and original client A later presents its pre-recovery token
- **THEN** both B and C are flagged as twin copies and split into new device identities on access

#### Scenario: Contending recovery credentials split without original device returning

- **WHEN** client B and client C independently recover device A's identity during the probation window and B accesses the service again
- **THEN** the contending recovery credential is detected as a conflict and split into a distinct device identity

### Requirement: Recovery probation isolates baseline fingerprints from unverified observations

The system SHALL preserve an established device's baseline fingerprint while a recovered credential is in probation, promoting observations to the baseline only after probation expires without conflict.

#### Scenario: Probation fingerprint report does not overwrite original baseline

- **WHEN** client B recovers device A's identity and submits modified fingerprint features during the active probation window
- **THEN** device A's stored baseline fingerprint for future recovery remains A's pre-recovery baseline

#### Scenario: Expired unsplit probation allows baseline update

- **WHEN** a recovered credential's probation window expires with no twin conflict and the client reports a new fingerprint
- **THEN** the system updates the device's baseline fingerprint with the new observation

#### Scenario: Registration fails or all credential slots are occupied

- **WHEN** a matched device cannot accept another recovery registration
- **THEN** the engine issues only a fresh identity, emits no recovery event and preserves all live registrations

#### Scenario: An ordinary request exposes a conflict before the end of probation

- **WHEN** an original credential returns on an allowed request and the conflicting credential reappears after the seven-day probation window
- **THEN** the conflict still triggers a split through the last valid second of the recovered credential, without changing the original baseline
