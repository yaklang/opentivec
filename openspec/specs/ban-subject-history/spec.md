# ban-subject-history Specification

## Purpose
Keep a subject's recent ban history accurate when a device ban gains an account after creation.

## Requirements

### Requirement: Record a subject when it first joins an active ban

When an extension first adds a subject to a ban, the store SHALL record one offense for that subject under the tenant or, without a tenant, the normalized site. The history window SHALL run for seven days from that addition. The existing entity SHALL retain its level.

#### Scenario: The ban expires naturally

- **WHEN** a subject joins an active device ban and the ban subsequently expires
- **THEN** lookup returns no active hit and the subject remains flagged under the same owner until the seven-day boundary

#### Scenario: The same subject is supplied again

- **WHEN** a subject appears twice in an extension or reappears on a later extension of the same entity
- **THEN** its history counts the first addition once and preserves that expiry, even if the label or pointer lifetime changes

#### Scenario: A subject has prior history

- **WHEN** a previously banned subject joins an active ban at level one
- **THEN** that ban stays at level one and a subsequent independent ban within the history window counts both offenses

#### Scenario: The extension is skipped

- **WHEN** a grace key prevents an extension
- **THEN** the proposed subject gains no history

#### Scenario: An operator lifts the ban

- **WHEN** an operator lifts an active ban after a successful extension
- **THEN** the lift clears the added subject's history along with the original identifiers' history

#### Scenario: A concurrent operation changes the membership

- **WHEN** another operation adds a subject or removes the entity before an extension, inheritance or lift commits its earlier view of the members
- **THEN** the store SHALL reject the stale update before it can repeat an offense, discard the subject or recreate the lifted entity
