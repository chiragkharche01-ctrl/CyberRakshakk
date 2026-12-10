# CyberRakshak V3 implementation and verification report

Date: 10 December 2026

## Delivered changes

- Added an IP assessment engine for one globally routable IPv4 or IPv6 host. It performs reverse DNS, TCP connect observations on a fixed allowlist (22, 25, 53, 80, 443, 587, 8080, 8443), and bounded HTTP/TLS and selected security-header observations on responding web endpoints.
- Added automatic/manual website and IP target selection. The API validates the target independently and refuses private, loopback, link-local, reserved and other non-global addresses on the public worker.
- Updated website fetches to validate DNS answers and connect to a validated literal IP while retaining the original Host header and TLS SNI/hostname check. Redirects are limited to HTTP(S) on ports 80 and 443 and each destination is checked again.
- Added additive database migration 005 for target type, score coverage, timing, inconclusive counts, and structured finding evidence. Existing account and scan rows are preserved.
- Added deterministic finding IDs and evidence metadata; clarified inconclusive checks and made scores unavailable if no weighted checks apply. Reports and dashboards now show coverage and inconclusive results.
- Added cooperative scan cancellation, glass surfaces, a blue accent theme, reduced-motion support, an original SVG shield asset, and a logo activation transition into sign-in.

## Verification performed

- Python compilation: passed for the project Python modules.
- JavaScript syntax: `node --check static/js/app.js` passed.
- Backend tests: **125 passed, 5 skipped**. The suite includes added IP validation, bounded-observation, persistence, and private-address rejection tests. The new IP API test replaces the outbound worker inside the test; it did not contact the public target used in its fixture.
- Browser smoke check: loaded the actual app in headless Chromium at desktop and mobile viewports, captured landing and login screenshots, clicked the activation CTA, and observed no browser page errors.
- The full bundled browser end-to-end suite was not run because its launcher points to fixed paths from the original author environment and includes a live third-party website scan. No third-party scan was initiated for this report.

## Scanner restrictions and known limitations

- Public IP scanning is single-host only. It uses TCP connect checks, not a full port scanner; it does not use UDP, enumerate networks, authenticate, exploit, guess passwords, evade controls, or modify services. A responsive port is not labeled a vulnerability.
- Private laboratory scanning through a separately scoped local worker is not included. The public service rejects private and special-use ranges.
- The authorization checkbox records user self-attestation and a timestamp. It does not cryptographically verify ownership or permission. Before opening IP scanning to untrusted public users, add an ownership-verification gate or restrict access to trusted tenants.
- Website DNS answers are pinned for the TCP connection, and redirect targets are revalidated. Egress firewalling remains recommended as deployment defense in depth.
- The score is a deterministic posture indicator for the checks performed, not a guarantee of security. IP-only scans may have no weighted checks; those correctly show no score. The PDF records that limitation.
- `VALIDATING` and persisted `BLOCKED` lifecycle records are not used: validation and blocking happen before a scan record is created. Cancellation is cooperative and waits for a bounded in-flight request to return.

## Screenshots

- `docs/screenshots/v3_landing_desktop.png`
- `docs/screenshots/v3_landing_mobile.png`
- `docs/screenshots/v3_login_mobile.png`

