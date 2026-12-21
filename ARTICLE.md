# HTTP 200 Isn’t an MCP Result: A 300-Host Discovery Study

Ojus Save · Independent research · December 20, 2026

An HTTP success status can conceal an unsuccessful MCP request. In a fresh sample of 300 registry-listed hosts, 134 of the 298 Streamable HTTP endpoints returned HTTP 200 to a modern discovery request. Only 61 returned the expected discovery-result structure. Counting status codes alone would have reported 45.0% success; inspecting the protocol response reduced that figure to 20.5%.

The same endpoints produced 174 structurally valid results for a legacy initialization request (58.4%). These are measurements of two different discovery operations and protocol revisions. Neither percentage measures servers with accessible tools or absent authentication.

## What we measured

The MCP ecosystem spans two protocol eras. Revision 2026-07-28 places version, identity and capabilities on each request and defines the server/discover operation. Earlier revisions use an initialize exchange. A measurement must specify which operation and revision it sends. [MCP versioning](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning), [server discovery](https://modelcontextprotocol.io/specification/2026-07-28/server/discover).

We fetched all 1,002 pages of the official registry’s latest-version listing between 21:08:35 and 21:16:56 UTC on December 20. The capture contained 100,154 entries, of which 98,618 were explicitly marked latest and active.

The eligible frame contained 68,242 distinct URLs, 68,343 URL/transport pairs and 54,113 hostnames. We admitted declared Streamable HTTP or SSE endpoints using an ASCII HTTPS URL on port 443, excluding URLs with query strings, fragments, userinfo, templates or whitespace. The released frame-count table records exclusions as declarations; they must not be subtracted from a distinct-URL denominator.

Using seed 20261220, we selected one endpoint uniformly from each hostname’s sorted eligible endpoints, then selected 300 hostname representatives without replacement. The final sample contained 298 Streamable HTTP endpoints and 2 deprecated SSE endpoints. A hostname is not an operator: several hostnames may belong to one organization, while a shared hostname may represent many publishers.

Every Streamable HTTP endpoint received a credential-free server/discover request under revision 2026-07-28, followed by a credential-free initialize request proposing revision 2025-11-25. Headers and per-request metadata were supplied as required for the modern request. Every SSE endpoint received an opening GET. The fixed two-request sequence was a measurement design, not a production client’s fallback algorithm. [HTTP transport requirements](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http).

The final probe pass ran from 21:23:59 to 21:25:21 UTC. It used the same frozen frame and sample as an earlier pass that exposed an address-selection defect: 12 dual-stack targets were assigned IPv6 addresses that the runner could not route. We corrected the scanner to prefer IPv4 when available and repeated the entire sample. Both passes are retained; all results below use the corrected pass.

## The response body changes the result

A successful modern result required HTTP 2xx, JSON-RPC 2.0, the matching integer request ID, a nonempty list of string supportedVersions and a capabilities object. A successful legacy result required HTTP 2xx, the matching JSON-RPC envelope and an initialization result containing protocolVersion, capabilities and serverInfo with a name and version.

These are structural checks. A legacy server may negotiate an earlier protocol revision; an expected initialization result is not proof of a completed session or full protocol conformance.

| Observed outcome | Modern discovery | Legacy initialization |
|---|---:|---:|
| Expected protocol result | 61 | 174 |
| Matching JSON-RPC error | 78 | 0 |
| Other HTTP 2xx body | 2 | 1 |
| HTTP 401/403 challenge | 95 | 98 |
| Other HTTP error | 53 | 16 |
| Redirect | 1 | 1 |
| No HTTP response | 8 | 8 |
| Total HTTP endpoints | 298 | 298 |

The modern request returned HTTP 200 134 times. Of those responses, 73 did not contain the expected discovery result: 54.5% of the HTTP-200 group. The raw records distinguish matching JSON-RPC errors from bodies with missing or unexpected result fields. This distinction is visible in the released per-endpoint CSV.

The paired results also matter. 60 endpoints returned the expected result for both operations. Another 114 returned it only for legacy initialization, while 1 returned it only for modern discovery. “Only” describes this measurement; a challenge, routing error or unsupported request can prevent an expected result without establishing that the server lacks the corresponding capability.

The two operations differ in both method and protocol revision, and they were sent in a fixed order. The gap therefore cannot be attributed to one isolated feature. It does demonstrate why a census must disclose its request and examine its response before naming a success rate.

The 2 SSE observations are reported separately in summary.json. An opening event stream is not equivalent to an initialization result, so those observations are excluded from the 298-endpoint comparison.

## What the authorization metadata advertised

Across all 300 selected endpoints, 100 returned an HTTP 401 or 403 on at least one applicable probe (33.3%). 100 returned 401 and 0 returned 403. The union counts each endpoint once; adding the two HTTP columns would double-count many hosts.

For challenged endpoints, we attempted protected-resource metadata discovery from the challenge’s resource_metadata parameter, or the path-specific and root well-known locations when that parameter was absent. We found 94 parsed resource documents containing at least one authorization-server identifier. 88 had a resource string exactly equal to the sampled URL. This lexical match is reported as a feature, not a compliance grade.

We inspected only the first listed authorization server. We found 92 endpoint observations with an authorization metadata document whose issuer string matched that selected issuer exactly. The metadata lookup followed the specified OAuth and OpenID Connect discovery-location order. [Authorization-server discovery](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/authorization-server-discovery).

| Advertisement in accepted issuer metadata | Count | Share of 92 |
|---|---:|---:|
| Client ID Metadata Documents | 36 | 39.1% |
| Dynamic Client Registration endpoint | 87 | 94.6% |
| PKCE S256 method | 92 | 100.0% |

The registration advertisements overlapped: 32 observations advertised both CIMD and DCR, 4 CIMD alone, 55 DCR alone and 1 neither. Pre-registration remains another possible client-registration route, so “neither advertised” is not itself a failure.

These fields describe advertisements. We did not register clients, request tokens, test PKCE enforcement or test whether an advertised registration endpoint worked. MCP authorization is optional; discovery responses also cannot establish the access policy of later operations. [MCP authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization).

## Retention and validation

The private archive retains all registry pages, the derived frame, the selected URLs, exact captured response-body bytes, request payloads, timestamps and checksums. Response bodies were capped at 16 KiB; 0 protocol-probe bodies hit that cap. Set-Cookie, Authorization, Proxy-Authorization and MCP-Session-Id response headers were omitted and never reused.

The collector used ten workers, at least one second between request starts to the same hostname, normal TLS certificate validation, public-address checks, no retries and no followed redirects. It sent no credentials, client registrations, token requests or tool/resource operations.

All 39 offline contract tests passed. The replay validator checked all 300 observations, 598 protocol responses and 803 distinct endpoint/metadata request-attempt records. It reconstructed the frame and seeded sample, verified captured-byte hashes, separately classified JSON/SSE responses, recounted metadata features and checked CSV equality. Registry requests are additional to that request-attempt count.

The publication bundle contains the feature CSV, data dictionary, scanner, tests, results, methods and an offline reproduction script. Running python3 reproduce.py recomputes the published endpoint-level totals. Original endpoint identities and bounded response captures remain in the private archive; they are not represented as publicly available raw data.

## How to use these findings

For a measurement report, name the operation, protocol revision, sampling unit, outcome definition and denominator together. Preserve JSON-RPC errors even when HTTP returns 200. Keep legacy initialization, modern discovery and opening SSE responses distinct. Separate transport failures from protocol errors, and separate metadata advertisements from tested behavior.

For a client implementation, use the protocol’s documented version and compatibility behavior. A blanket “2xx means ready” check would have misread 73 modern responses in this sample.

This study is a bounded observation from one cloud runner and one frozen registry frame. URL exclusions, self-published listings, non-atomic pagination, transient failures, fixed probe order and hostname/operator differences limit generalization. A discovery response does not establish accessible tools, authorization correctness or vulnerability. The study does not estimate those outcomes or infer a trend from earlier, unavailable records.

AI assistance was used for implementation, analysis and editorial preparation. Validation consisted of the included automated tests and record-replay checks.
