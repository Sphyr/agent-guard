# Sphyr Machine Contract Policy

## Scope and Binding

This policy is the engineering-standard contract for machine-readable trust surfaces.
It is binding for changes under TRUST-01, TRUST-02, and TRUST-03:

- `/.well-known/sphyr-config`
- `/v1/status`
- `https://sphyr.io/changelog/rss.xml`
- `https://sphyr.io/changelog/feed.json`

When this policy conflicts with ad hoc docs or implementation comments, this policy wins.

## Versioning Rules

Machine contracts MUST include a stable `schema_version` field.

- Breaking changes MUST increment the major version (for example: `1.x` to `2.0`).
- Non-breaking additive changes SHOULD increment the minor version.
- Patch version increments MAY be used for typo or metadata fixes that do not affect parsing behavior.
- Producers MUST keep field names stable within a major version.

## Breaking vs Non-breaking Classification

Breaking changes (MUST be treated as breaking):

- Removing a required field.
- Renaming an existing field.
- Changing field type or semantics in a way that invalidates old parsers.
- Changing status/error enum values without preserving prior values.

Non-breaking changes (SHOULD be preferred prelaunch and postlaunch):

- Adding optional fields.
- Adding enum values where unknown-value handling is documented.
- Adding endpoints or metadata fields that do not alter required contract keys.

## Compatibility Guarantees

Producer guarantees:

- Producers MUST preserve required fields and documented semantics for the active major version.
- Producers MUST emit deterministic JSON shape and explicit cache behavior.
- Producers MUST not emit compatibility shims that hide undefined behavior.

Consumer expectations:

- Consumers MUST ignore unknown fields (forward-compatible parsing).
- Consumers SHOULD validate required fields and `schema_version`.
- Consumers MUST treat unknown enum values as non-fatal unless explicitly marked breaking.

## Deprecation Policy (Prelaunch)

Sphyr is prelaunch, so deprecation cadence is lightweight but explicit.

- Any planned breaking change MUST be announced in changelog feeds before rollout.
- Planned removals SHOULD include at least one release note lead time.
- Changelog entries MUST use explicit `breaking_change` metadata.
- Discovery and status contracts MUST include enough context for safe client fallback behavior.

## Freshness and SLO Expectations

### Discovery (`/.well-known/sphyr-config`)

- SHOULD be cacheable with short TTL and stale-while-revalidate.
- Metadata SHOULD reflect release-generated values, not hand-edited literals.

### Status (`/v1/status`)

- MUST include explicit freshness markers (`last_updated`, `data_as_of`, or equivalent).
- MUST publish degraded/outage state rather than fail with empty payloads.
- SHOULD provide bounded history for trend consumers.

### Changelog Feeds (RSS + JSON)

- MUST remain machine-readable and deterministic for unchanged inputs.
- SHOULD use explicit cache policy suitable for polling clients.
- MUST include authoritative breaking metadata (`breaking_change`).

## Stale and Degraded Semantics

Producers:

- MUST return explicit `degraded` or `outage` status when live telemetry is unavailable.
- MUST include stale timestamp metadata when serving last-known-good data.
- MUST avoid silent partial responses that hide degradation.

Consumers:

- MUST treat stale/degraded markers as actionable state.
- SHOULD continue with last-known-good data when stale markers are present.
- SHOULD alert operators when stale duration exceeds local tolerance.

## Unknown Fields and Forward Safety

- Producers MAY add optional fields without prior coordination if this policy is preserved.
- Consumers MUST ignore unknown fields and continue processing required fields.
- Producers MUST NOT repurpose existing fields for unrelated meaning.

## Source of Truth and Provenance

Release-generated trust artifacts are authoritative for contract metadata.

- The maintainers' release tooling (not part of this repository) is the producer of release trust metadata.
- Runtime contract values MUST be derived from release artifacts or controlled env injection.
- Changelog `breaking_change` metadata MUST come from release-process inputs, not prose heuristics.
- Documentation MUST identify provenance for machine contract fields that are release-injected.

## Change Governance (Lightweight)

- Changes to TRUST-01/02/03 contracts MUST update relevant acceptance criteria in active plans.
- New or changed contract behavior MUST be testable via deterministic checks.
- Contract updates SHOULD include a short rationale in plan or summary artifacts.

This policy intentionally avoids heavyweight approval workflows; the gate is explicit criteria plus passing verification.
