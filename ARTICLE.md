# HTTP 200 Isn’t an MCP Result: A 300-Host Discovery Study

Ojus Save · December 20, 2026

One MCP endpoint returned HTTP 200 to a `server/discover` request with this body:

```json
{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"Method not found: server/discover"}}
```

The HTTP request completed. The MCP method was rejected. A scanner that records only the status code loses that distinction.

In this study, **134 endpoints returned HTTP 200 to discovery requests. Only 61 returned the expected discovery result.** Another 71 returned matching JSON-RPC errors, and two returned bodies that failed the result checks. More than half of the HTTP-200 responses would have been counted incorrectly as successful discovery.

That changes the reported success rate from **45.0% to 20.5%** across the 298 HTTP endpoints tested. Both numbers come from the same requests; the difference is whether the measurement stops at HTTP or checks the MCP response.

## Sending both requests to the same endpoints

The sample contained 300 distinct hosts from the official MCP Registry: 298 declared Streamable HTTP endpoints and two older SSE endpoints. The SSE observations are reported separately because opening an event stream is a different operation.

Each HTTP endpoint received two requests, without credentials: `server/discover` using revision `2026-07-28`, followed by `initialize` proposing `2025-11-25`. The newer protocol uses per-request metadata and server discovery; older revisions use the initialization exchange. The collector supplied the headers and metadata for each request. [MCP versioning](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning), [server discovery](https://modelcontextprotocol.io/specification/2026-07-28/server/discover).

For a discovery result to count, it had to contain a matching JSON-RPC response ID, a nonempty list of supported versions, and a capabilities object. An initialization result needed a matching response ID, protocol version, capabilities, and server name and version. Both checks required an HTTP success status. A server could negotiate an older version during initialization.

| Response | Discovery | Initialization |
|---|---:|---:|
| Expected result | 61 | 174 |
| Matching JSON-RPC error | 78 | 0 |
| Other HTTP 2xx body | 2 | 1 |
| HTTP 401 | 95 | 98 |
| Other HTTP error | 53 | 16 |
| Redirect | 1 | 1 |
| No HTTP response | 8 | 8 |
| Total | 298 | 298 |

The table includes all responses, so its 78 discovery errors include seven returned outside HTTP 200.

**114 endpoints returned the expected initialization result but no expected discovery result.** Sixty returned both, and one returned only the discovery result. A measurement using just one operation would give a substantially different picture of this same sample.

The requests differed in both method and protocol revision, and discovery always ran first. This comparison cannot isolate the cause of the gap. It does make a practical case for including the operation and version in a reported success rate. “MCP works” is too broad a label for what either probe established.

## Following the authentication responses

Across the full 300-host sample, 100 endpoints returned HTTP 401 on at least one probe. None returned 403. For those hosts, the collector looked for protected-resource metadata, then inspected the first authorization server listed in the document.

It found 94 resource documents listing authorization servers. For 92 endpoint observations, it retrieved authorization metadata whose issuer exactly matched the selected issuer. Within that group:

| Advertised feature | Count out of 92 |
|---|---:|
| Client ID Metadata Documents (CIMD) | 36 |
| Dynamic Client Registration (DCR) endpoint | 87 |
| PKCE S256 | 92 |

CIMD and DCR overlapped: 32 advertised both, four CIMD alone, 55 DCR alone, and one neither. Pre-registered clients are another possibility, so the absence of both advertisements does not establish that a client cannot connect. [MCP authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization).

These counts come from metadata. The study did not register clients, obtain tokens, or test whether the advertised features worked. It also made no tool calls. A discovery response alone says nothing about whether a later tool operation requires authentication.

## Scope and reproducibility

The collection ran on December 20, 2026. The eligible registry frame contained 54,113 hostnames. Sampling used seed `20261220`, selected one endpoint per hostname, and then selected 300 hosts without replacement. Eligible URLs used HTTPS on port 443 and excluded query strings, templates, fragments and userinfo.

There was a collector bug in the first pass: it chose IPv6 addresses that the runner could not route for 12 dual-stack hosts. After changing address selection to prefer IPv4, the entire frozen sample was measured again. Every result in this article comes from that corrected pass.

The collector used one cloud runner, no retries, no followed redirects, a 16 KiB response cap and at least one second between request starts to the same hostname. These choices leave room for transient failures. Registry listings also are not a census of deployed MCP servers, and distinct hostnames are not necessarily distinct operators.

The [repository](https://github.com/ojusave/mcp-discovery-study) contains the 300-row de-identified dataset, collector, tests, full [methods](https://github.com/ojusave/mcp-discovery-study/blob/main/METHODS.md), and reproduction script. The response totals can be recomputed offline. Original endpoint identities and captured response bodies remain in the private research archive.

All 39 contract tests passed. The separate replay validator checked 598 protocol responses and the published calculations against the retained records. To check the released dataset and run the tests:

```sh
python3 reproduce.py
python3 -m unittest discover -p 'test_*.py' -v
```

The article and collection workflow were prepared with AI agents. The included tests and replay checks document the validation performed.

[Archived study and dataset on Zenodo](https://doi.org/10.5281/zenodo.25473527) · DOI: `10.5281/zenodo.25473527`
