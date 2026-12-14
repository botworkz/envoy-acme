# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Changed

- If an attempt fails once the CA has been told to validate, the next one is 15
  minutes later, and then less and less often, rather than at every tick, so
  that it doesn't use up the CA's limits. The CA's reason is logged. See
  `docs/operator/configuration.md`.
- The certificate there is, if it is still valid, is now published while it is
  due for renewal too, while backing off, and if it lacks a name which was added.
- **Breaking:** `FilesystemSink` now writes only `<first-domain>.secret.yaml`
  with the certificate chain and private key embedded as `inline_string` values.
  The standalone `<first-domain>.cert.pem` and `<first-domain>.key.pem` files
  are no longer written.  Operators consuming those files outside of Envoy must
  extract the PEM content from the inlined secret.yaml
  (e.g. `awk '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/' <file>`).
  This change makes each renewal a single atomic filesystem event, eliminating
  the cert/key mismatch window (`KEY_TYPE_MISMATCH`) previously observable by
  Envoy's SDS directory watcher between sequential file writes.
- The `secret.yaml` file is now written with mode `0o600` (previously `0o644`)
  because it contains the private key inline.
- **Breaking:** Unknown keys in `acme:`, `cert_sink:`, `log:`, and the HTTP
  filter `filter_config` are now **rejected at startup** with an error that
  names the offending field. Any config containing stale or mistyped keys
  (e.g. `directory_cluster:`, `celr_dir:`) will fail to load. Update your
  configs to remove any unrecognised keys before upgrading.
- `issuance_timeout_seconds` default raised from 120 s to 300 s (#140).
- ACME directory URI must use `https://` unless `allow_insecure_directory: true`
  is set (custom profile only).

### Added

- `cert_sink.pem`: also write the certificate and key as PEM files, for servers
  other than Envoy.
- `directory_profile` field (`staging`, `production`, `custom`) to select a
  known ACME directory by name (#16).
- IDNA domain normalisation: Unicode (U-label) and Punycode (A-label) inputs
  are accepted and normalised to A-label per RFC 5890 / UTS#46 (#121, #144).
- `contact` field validation: only `mailto:` URIs are accepted (#141).
- `envoy_acme_account_state` gauge for operator alerting on account health (#108).
- `envoy_acme_issuance_duration_seconds` histogram (#42).
- Startup warning when `state_dir` is group- or world-readable (#107).
- Startup warning when `state_dir` and `cert_dir` are on different filesystems
  (#151). Set `ENVOY_ACME_ALLOW_CROSS_FS_DIRS=1` to suppress.
- Challenge token TTL eviction for `ChallengeStore` (#93).
- RAII drop-guard for challenge tokens on order teardown (#145).
- Bundle sentinel integrity check (`bundle.ok` SHA-256 verification) (#39, #64).
- Liveness watchdog escalation (#40).
- Periodic heartbeat logs (#43).
- Backoff with jitter on issuance failure (#14).
- Atomic writes for all state files (#27, #38).

### Fixed

- An order no longer fails with `missing field 'token'` when the CA offers a
  challenge which has no token, as Let's Encrypt does with `dns-persist-01`.
  `instant-acme` is updated to 0.8.6 for this.
- Requests to the CA carry the `User-Agent` `envoy-acme/<version>` without a
  `directory_ca_file` too: they had none. They are now made over HTTP/1.1, as
  they were with one.
- The certificate request no longer has the common name `rcgen self signed
  cert`, for which Let's Encrypt refused it: `Cannot issue for "rcgen self
  signed cert"`. It has no subject, only the domains.

## [0.0.1] - 2026-06-29

Initial implementation.

[Unreleased]: https://github.com/botworkz/envoy-acme/compare/v0.0.1...HEAD
[0.0.1]: https://github.com/botworkz/envoy-acme/releases/tag/v0.0.1
