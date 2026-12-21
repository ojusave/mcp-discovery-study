| Outcome | Modern discovery | Legacy initialization |
|---|---:|---:|
| http_auth_or_access_challenge | 95 | 98 |
| jsonrpc_error | 78 | 0 |
| other_http_2xx | 2 | 1 |
| other_http_error | 53 | 16 |
| redirect | 1 | 1 |
| transport_error | 8 | 8 |
| valid_discovery_result | 61 | 0 |
| valid_initialize_result | 0 | 174 |

Paired classifications:

| Modern | Legacy | Hosts |
|---|---|---:|
| http_auth_or_access_challenge | http_auth_or_access_challenge | 94 |
| http_auth_or_access_challenge | valid_initialize_result | 1 |
| jsonrpc_error | http_auth_or_access_challenge | 3 |
| jsonrpc_error | valid_initialize_result | 75 |
| other_http_2xx | other_http_2xx | 1 |
| other_http_2xx | valid_initialize_result | 1 |
| other_http_error | other_http_error | 16 |
| other_http_error | valid_initialize_result | 37 |
| redirect | redirect | 1 |
| transport_error | transport_error | 8 |
| valid_discovery_result | http_auth_or_access_challenge | 1 |
| valid_discovery_result | valid_initialize_result | 60 |
