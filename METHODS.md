# MCP discovery study — 2026-12-20 rerun

Owner: Ojus Save. This is a new study. It does not restore or validate the missing 2026-12-14 observations.

## Fixed collection protocol

Fetch every page of the official MCP Registry latest-version listing, retaining compressed original response bytes, URLs, timestamps and SHA-256 digests. Retain only entries explicitly marked latest and active. The sampling frame contains declared streamable-http or sse endpoints with an ASCII HTTPS URL on port 443, with no query, fragment, userinfo, template or whitespace. Record exclusion counts and retain the derived frame.

With Python random.Random(20261220), sort hosts; select one uniformly random endpoint from each host's sorted endpoint list; then sample 300 host representatives without replacement. A hostname is the unit, not an organization. Keep the exact frame and sample. Do not replace an endpoint after a failure.

For each selected streamable-http endpoint, issue two credential-free metadata probes in fixed order:
1. server/discover under revision 2026-07-28, including matching per-request metadata and HTTP headers.
2. initialize under legacy revision 2025-11-25.

For a selected deprecated SSE endpoint, issue one opening GET. Opening an SSE stream is reported separately and does not establish a successful MCP session.

Both modern and legacy probes are sent even when the first succeeds or challenges. This is a paired observation design, not a production client's fallback algorithm. The second probe can be affected by order and is never interpreted as an independent host sample.

When at least one probe returns HTTP 401 or 403, try resource metadata from the challenge header, otherwise the path-specific and root well-known locations. For a parsed resource document, inspect only its first listed authorization server. Try the three standard issuer-path discovery locations (two when no path is present). Accept an authorization metadata document only when its issuer string exactly matches the selected issuer. Report advertised CIMD, DCR and S256; do not test their enforcement or registration.

No credentials, cookies, session identifiers, registrations, logins, token requests, tools/list, tools/call, resources/read, or prompts/get are sent. No authorization-bypass or cryptographic tests are performed.

## Request and retention bounds

Ten workers; no retries; no followed redirects; at least one second between request starts to the same hostname; ten-second socket/body budget; 16 KiB body cap. DNS answers must all be public addresses and the TLS connection is pinned to the selected resolved address with normal certificate and hostname validation. IPv4 is preferred when available; otherwise the first sorted IPv6 address is attempted. There are no address retries. DNS resolution itself uses the operating system resolver. Shared metadata URLs are fetched once and the original response and timestamp are copied into affected endpoint records.

Raw endpoint records retain exact captured body bytes as base64 and their SHA-256, timestamps, request payloads and non-sensitive response headers. Set-Cookie, Authorization, Proxy-Authorization and MCP-Session-Id headers are omitted; none are reused. Stream capture can stop after the final JSON-RPC response or an SSE endpoint event. Byte-cap and read-error flags remain in the records.

The identifying User-Agent includes Ojus's existing GitHub profile and email address.

## Operational classifications

Valid discovery and initialize results require matching JSON-RPC version/id, success HTTP status and expected result structure. HTTP 200 HTML or malformed JSON is not a protocol success. JSON-RPC errors, other 2xx bodies, redirects, non-challenge HTTP errors, transport errors and local request-policy blocks remain distinct. HTTP 401 and 403 are described as authentication-or-access challenges; 403 can have non-authentication causes.

No category is named secure, fully compliant, exposed tools, or no authentication. Successful anonymous discovery says only that the discovery operation succeeded.

The final measurement pass reuses the frozen registry frame from the initial pass. During audit, the initial pass was found to prefer unroutable IPv6 addresses for 12 dual-stack targets. The final pass corrects address selection and repeats all probes on the identical 300-host sample; the initial pass is retained separately.

## Validation and access

Offline tests cover protocol classification, SSE framing, metadata discovery, exact issuer/resource comparisons, frame deduplication, deterministic sampling, credential omission, body caps and public-address checks. The validator checks all captured-byte hashes, reconstructed frame/sample, record completeness, independent response classification, metadata capability recount, rate spacing, public CSV equality and package checksums.

Raw records and registry pages are committed to this private branch and additionally retained as a downloadable Actions artifact. The public subset includes only pseudonymous endpoint IDs and measured feature columns; no endpoint URLs, hostnames, IP addresses, response bodies, cookies or issuer identities.

The study cannot establish tool access, authentication enforcement, vulnerability prevalence, organizational prevalence or a time trend from the missing December 14 data. Registry pagination is a collection window, not an atomic snapshot. One cloud runner and one pass are used; geography, transient errors, stale listings, eligibility exclusions and fixed probe order limit interpretation.

## Reproduction

Python 3.11 or later, standard library only.

    python3 -m unittest discover -s study -p 'test_*.py' -v
    python3 study/scanner.py run --out new-run --n 300 --seed 20261220
    python3 study/validate.py new-run

Running the first command is offline. The collection command sends the bounded requests described above. Replaying already saved data requires no network:

    python3 study/scanner.py analyze --out saved-run
    python3 study/validate.py saved-run

Canonical references:
- https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning
- https://modelcontextprotocol.io/specification/2026-07-28/server/discover
- https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http
- https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/authorization-server-discovery
