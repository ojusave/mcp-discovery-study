# Data dictionary

One row represents one selected endpoint from one distinct hostname. IDs E0001–E0300 are sample positions and do not encode a domain or organization.

Empty CSV cells mean not observed or not applicable, not False. Boolean cells contain True or False. HTTP status is blank when there was no HTTP response. Categories are operational observations.

| Column | Meaning |
|---|---|
| endpoint_id | Anonymous sample identifier |
| transport | Registry-declared streamable-http or sse |
| required_headers_declared | At least one deduplicated registry declaration marked a header as required |
| modern_status / legacy_status / sse_status | HTTP status for that probe; blank if no HTTP response |
| modern_class / legacy_class / sse_class | Outcome category described below; blank when that probe does not apply |
| challenge_any | At least one probe returned 401 or 403 |
| challenge_401_any / challenge_403_any | At least one probe returned that status |
| resource_document_found | A HTTP 200 JSON resource document with a nonempty string list of authorization servers was found |
| resource_exact_match | Resource string equals the sampled URL exactly; lexical comparison, not a compliance verdict |
| authorization_servers_listed | Number in the selected resource document; only the first was inspected |
| issuer_matched_metadata | HTTP 200 authorization metadata with issuer string identical to selected issuer was found |
| cimd_advertised | Accepted issuer metadata contains client_id_metadata_document_supported: true |
| dcr_advertised | Accepted issuer metadata contains a nonempty string registration_endpoint |
| pkce_s256_advertised | Accepted issuer metadata's code_challenge_methods_supported list contains S256 |
| modern_body_truncated / legacy_body_truncated / sse_body_truncated | Response exceeded the 16 KiB capture cap |

Outcome categories:
- valid_discovery_result: HTTP 2xx, JSON-RPC 2.0, matching integer ID, a nonempty list of string supportedVersions, and a capabilities object.
- valid_initialize_result: HTTP 2xx, JSON-RPC 2.0, matching integer ID, string protocolVersion, capabilities object, and serverInfo containing string name/version.
- http_auth_or_access_challenge: HTTP 401 or 403; no claim about the underlying authentication mechanism.
- jsonrpc_error: a matching JSON-RPC error response.
- other_http_2xx: HTTP success status without the expected successful protocol result.
- redirect: HTTP 3xx; not followed.
- other_http_error: other HTTP error, including malformed/missing protocol bodies.
- transport_error: no HTTP response, such as DNS/TLS/connect failure.
- policy_blocked: the scanner declined the request under its URL/public-address policy.
- sse_stream_opened: successful HTTP status and text/event-stream media type on an opening SSE GET; does not establish initialized MCP or accessible tools.

Denominators in summary.json:
- n: all 300 sampled hosts.
- probes.<kind>.n: endpoints on which that specific probe was applicable.
- capabilities_among_matched_metadata.denominator: endpoints with an accepted, issuer-matched authorization metadata document, including repeated observations of shared issuers.
- metadata_registration_cross_tab: combinations of CIMD and DCR advertisement, over the matched-metadata endpoint denominator.
