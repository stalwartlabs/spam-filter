# Change Log

All notable changes to this project will be documented in this file. This project adheres to [Semantic Versioning](http://semver.org/).

## [3.0.8] - 2026-12-20

### Added
- `url-rewriters` list of services that rewrite links, with Microsoft Defender Safe Links. Links rewritten by a listed service are checked for `PHISHING` by their original destination.

### Changed

### Fixed

## [3.0.7] - 2026-12-18

### Added

### Changed

### Fixed
- Removed the `STWT_COMPROMISED_ACCT_BULK` and `STWT_UNDISC_RCPTS_BULK` rules and the `DCC_BULK`, `COMPROMISED_ACCT_BULK` and `UNDISC_RCPTS_BULK` scores, which depended on a DCC check that Stalwart does not perform.

## [3.0.6] - 2026-12-16

### Added

### Changed

### Fixed
- Spamhaus PBL hits are only tagged for the connecting IP and `Received` header IPs, not for IP-like strings in the body or attachments (`RECEIVED_SPAMHAUS_PBL`, `RCVD_UNAUTH_PBL`).

## [3.0.5] - 2026-11-27

### Added
- Scores for the QR code tags: `HAS_QR_CODE`, `QR_CODE_HTML`, `QR_CODE_NON_URL`, `QR_RCPT_IN_URL`, `QR_CODE_LURE` and `QR_CODE_SHORT_BODY` (stalwartlabs/stalwart#1034).
- `HTML_IMAGE_ONLY` score.
- `STWT_QR_CODE_SHORT_BODY` rule, for a QR code in a message with little or no text.
- `STWT_QR_CODE_LURE` rule, for a QR code next to MFA, document signing, payroll or voicemail wording.

### Changed

### Fixed

## [3.0.4] - 2026-11-01

### Added

### Changed

### Fixed
- `SPAM_FLAG` only matches header values starting with `yes`, `true` or `spam`, not words such as `BAYES_00` (#7).

## [3.0.3] - 2026-10-25

### Added
- `AI_*` scores for the AI classifier categories and signals.
- `MIME_LIMIT_EXCEEDED` and `URL_REDIRECTOR_INSECURE` tags.
- `DKIM2_*` scores.
- `DISPOSABLE_BCC` and `FREEMAIL_BCC` scores.

### Changed
- Replaced the `LLM_*` scores with the `AI_*` scores.
- HTTP lookups use the `refreshInterval` property.

### Fixed
- Renamed `DISPOSABLE_REPLYTO` to `DISPOSABLE_REPLY_TO` to match the tag emitted by the server.

## [3.0.2] - 2026-09-21

### Added

### Changed
- Updated DNSBL rules to use the new `bit_and` function.

### Fixed

## [3.0.1] - 2026-09-06

### Added

### Changed
- Updated `DBL_SPAM` score from `6.5` to `4.5`.

### Fixed

## [3.0.0] - 2026-04-13

### Added

### Changed
- Migrated rule format to v0.16+ JMAP object format.

### Fixed

## [2.0.5] - 2025-12-16

### Added
- `PROB_SPAM_*` and `PROB_HAM_*` scores.

### Changed
- Update `SPAM_TRAP` score from `discard` to `15.0`.

### Fixed

## [2.0.4] - 2025-10-05

### Added

### Changed
- Update `STWT_PHISHTANK` url to use https.
- Download geolite2 ipv4 and ipv6 csv files.
- Remove `gmail.com` and other free mail services from trusted domains.

### Fixed
- Update `MW_SURBL_MULTI` compare to match official documentation.

## [2.0.3] - 2025-06-07

### Added
- Tag `BLOCKED_DOMAIN`.

### Changed

### Fixed

## [2.0.2] - 2025-01-19

### Added
- Remote free email provider list from `https://gist.github.com/okutbay/5b4974b70673dfdcc21c517632c1f984`.
- Remote disposable email list from `https://disposable.github.io/disposable-email-domains/domains_mx.txt`.

### Changed
- Removed Nix DNSBL.
- Removed `disposable-domains` list.
- Removed `freemail-providers` list.

### Fixed

## [2.0.1] - 2025-01-06

### Added
- Tag `RCPT_DOMAIN_IN_MESSAGE`.

### Changed
- Removed known DMARC senders list.
- Removed `ALLOWLIST_DMARC` and `BLOCKLIST_DMARC` tags.

### Fixed

## [2.0.0] - 2025-01-02

### Added
- Initial release.

### Changed

### Fixed
