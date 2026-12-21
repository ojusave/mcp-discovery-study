import base64, json, tempfile, pathlib, unittest
from unittest.mock import patch
import scanner as s

def response(obj=None,status=200,headers=None,raw=None):
    raw=raw if raw is not None else json.dumps(obj).encode()
    return {"status":status,"headers":headers or [["Content-Type","application/json"]],"body_base64":base64.b64encode(raw).decode(),"body_sha256":s.sha(raw),"body_bytes":len(raw),"body_truncated":False}
def discovery():
    return {"jsonrpc":"2.0","id":1,"result":{"supportedVersions":["2026-07-28"],"capabilities":{}}}
def initialize():
    return {"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"fixture","version":"1"}}}

class ContractTests(unittest.TestCase):
    def setUp(self):
        s.CACHE.clear()
        s.LAST_START.clear()
    def test_valid_modern(self): self.assertEqual(s.classify(response(discovery()),"modern"),"valid_discovery_result")
    def test_valid_legacy(self): self.assertEqual(s.classify(response(initialize()),"legacy"),"valid_initialize_result")
    def test_html_200_is_not_protocol_success(self): self.assertEqual(s.classify(response(raw=b"<html>login</html>"),"modern"),"other_http_2xx")
    def test_jsonrpc_error_200_is_not_protocol_success(self): self.assertEqual(s.classify(response({"jsonrpc":"2.0","id":1,"error":{"code":-32601}}),"modern"),"jsonrpc_error")
    def test_wrong_id_rejected(self):
        x=discovery();x["id"]=7
        self.assertEqual(s.classify(response(x),"modern"),"other_http_2xx")
    def test_boolean_id_rejected(self):
        x=discovery();x["id"]=True
        self.assertEqual(s.classify(response(x),"modern"),"other_http_2xx")
    def test_missing_capabilities_rejected(self):
        x=discovery();del x["result"]["capabilities"]
        self.assertEqual(s.classify(response(x),"modern"),"other_http_2xx")
    def test_nonstring_version_rejected(self):
        x=discovery();x["result"]["supportedVersions"]=[None]
        self.assertEqual(s.classify(response(x),"modern"),"other_http_2xx")
    def test_legacy_shape_not_modern(self): self.assertEqual(s.classify(response(initialize()),"modern"),"other_http_2xx")
    def test_401_challenge(self): self.assertEqual(s.classify(response({},401),"modern"),"http_auth_or_access_challenge")
    def test_403_challenge(self): self.assertEqual(s.classify(response({},403),"legacy"),"http_auth_or_access_challenge")
    def test_redirect_not_followed_or_success(self): self.assertEqual(s.classify(response(discovery(),302),"modern"),"redirect")
    def test_500_result_not_success(self): self.assertEqual(s.classify(response(discovery(),500),"modern"),"other_http_error")
    def test_transport_error(self): self.assertEqual(s.classify(response({},None),"modern"),"transport_error")
    def test_sse_does_not_claim_initialization(self): self.assertEqual(s.classify(response(raw=b": keepalive\n\n",headers=[["Content-Type","text/event-stream"]]),"sse"),"sse_stream_opened")
    def test_sse_rpc_multiline(self):
        raw=b": hello\r\n\r\nevent: message\r\ndata: "+json.dumps(discovery()).encode()+b"\r\n\r\n"
        self.assertEqual(s.classify(response(raw=raw,headers=[["Content-Type","text/event-stream"]]),"modern"),"valid_discovery_result")
    def test_sse_notifications_ignored(self):
        raw=b'data: {"jsonrpc":"2.0","method":"notifications/message"}\n\ndata: '+json.dumps(discovery()).encode()+b"\n\n"
        self.assertEqual(s.classify(response(raw=raw),"modern"),"valid_discovery_result")
    def test_quoted_resource_metadata(self):
        self.assertEqual(s.resource_candidates("https://example.com/mcp",'Bearer scope="a,b", resource_metadata="https://id.example.com/r"'),(["https://id.example.com/r"],"www_authenticate"))
    def test_unquoted_resource_metadata(self):
        self.assertEqual(s.resource_candidates("https://example.com/mcp","Bearer resource_metadata=https://id.example.com/r")[0],["https://id.example.com/r"])
    def test_well_known_order(self):
        self.assertEqual(s.resource_candidates("https://example.com/path/mcp","")[0],["https://example.com/.well-known/oauth-protected-resource/path/mcp","https://example.com/.well-known/oauth-protected-resource"])
    def test_root_well_known_deduplicated(self):
        self.assertEqual(s.resource_candidates("https://example.com/","")[0],["https://example.com/.well-known/oauth-protected-resource"])
    def test_as_path_discovery_order(self):
        self.assertEqual(s.as_candidates("https://id.example.com/tenant"),["https://id.example.com/.well-known/oauth-authorization-server/tenant","https://id.example.com/.well-known/openid-configuration/tenant","https://id.example.com/tenant/.well-known/openid-configuration"])
    def test_as_root_discovery(self):
        self.assertEqual(len(s.as_candidates("https://id.example.com")),2)
    def test_policy_all_exclusions(self):
        for u in ["http://example.com","https://u:p@example.com","https://example.com:8443","https://example.com/?token=a","https://example.com/#fragment","https://example.com/{id}","https://example.com/a b"]:
            with self.subTest(url=u): self.assertIsNotNone(s.policy(u))
    def test_policy_public_https_shape(self):
        self.assertIsNone(s.policy("https://example.com/mcp"))
    def test_ipv4_is_preferred_when_both_families_resolve(self):
        self.assertEqual(s.ordered_addresses(["2606:4700::1111","76.76.21.21","1.1.1.1"]),["1.1.1.1","76.76.21.21","2606:4700::1111"])
    def test_private_dns_is_blocked(self):
        with patch.object(s.socket,"getaddrinfo",return_value=[(2,1,6,"",("127.0.0.1",443))]):
            r=s.fetch("https://private.example/mcp","modern")
        self.assertEqual(r["error_type"],"PolicyError")
        self.assertIsNone(r["status"])
    def test_mixed_public_private_dns_is_blocked(self):
        with patch.object(s.socket,"getaddrinfo",return_value=[(2,1,6,"",("1.1.1.1",443)),(2,1,6,"",("10.0.0.1",443))]):
            r=s.fetch("https://mixed.example/mcp","modern")
        self.assertEqual(r["error_type"],"PolicyError")
    def test_modern_request_header_body_contract(self):
        x=s.request_body("modern")
        self.assertEqual(x["method"],"server/discover")
        self.assertEqual(x["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"],s.MODERN)
    def test_legacy_request_contract(self):
        self.assertEqual(s.request_body("legacy")["params"]["protocolVersion"],s.LEGACY)
    def test_metadata_issuer_mismatch_rejected(self):
        def f(url,kind):
            if "oauth-protected-resource" in url: return response({"resource":"https://m.example/mcp","authorization_servers":["https://id.example"]})
            return response({"issuer":"https://different.example","code_challenge_methods_supported":["S256"]})
        m=s.collect_metadata("https://m.example/mcp",[response({},401)],f)
        self.assertFalse(m.get("issuer_matched_metadata",False))
        self.assertEqual(len(m["authorization_server_attempts"]),2)
    def test_metadata_only_true_advertisement(self):
        def f(url,kind):
            if "oauth-protected-resource" in url: return response({"resource":"https://m.example/mcp","authorization_servers":["https://id.example"]})
            return response({"issuer":"https://id.example","client_id_metadata_document_supported":"true","registration_endpoint":"","code_challenge_methods_supported":["S256"]})
        m=s.collect_metadata("https://m.example/mcp",[response({},401)],f)
        self.assertTrue(m["issuer_matched_metadata"])
        self.assertFalse(m["cimd_advertised"])
        self.assertFalse(m["dcr_advertised"])
        self.assertTrue(m["pkce_s256_advertised"])
    def test_no_metadata_requests_without_challenge(self):
        def f(*a): raise AssertionError("Unexpected metadata request")
        self.assertFalse(s.collect_metadata("https://m.example/mcp",[response(discovery())],f)["attempted"])
    def test_shared_metadata_fetched_once(self):
        calls=[]
        def f(*a): calls.append(a);return response({})
        s.metadata_fetch("https://id.example/meta",f)
        s.metadata_fetch("https://id.example/meta",f)
        self.assertEqual(len(calls),1)
    def test_exact_resource_comparison_not_prefix(self):
        def f(url,kind):
            if "oauth-protected-resource" in url: return response({"resource":"https://m.example","authorization_servers":["https://id.example"]})
            return response({"issuer":"https://id.example"})
        m=s.collect_metadata("https://m.example/mcp",[response({},401)],f)
        self.assertFalse(m["resource_exact_match"])
    def test_frame_filters_deduplicates_preserves_required_header(self):
        def entry(name,remotes,active=True):
            return {"server":{"name":name,"remotes":remotes},"_meta":{"io.modelcontextprotocol.registry/official":{"isLatest":True,"status":"active" if active else "deleted"}}}
        base={"type":"streamable-http","url":"https://m.example/mcp"}
        pages=[{"servers":[entry("a",[base]),entry("b",[dict(base,headers=[{"name":"X-Api-Key","isRequired":True}])]),entry("c",[dict(base,url="https://bad.example/{key}")]),entry("old",[dict(base,url="https://old.example/mcp")],False)]}]
        frame,c=s.build_frame(pages)
        self.assertEqual(len(frame),1)
        self.assertTrue(frame[0]["required_headers_declared"])
        self.assertEqual(c["excluded_template_or_whitespace_declarations"],1)
        self.assertEqual(c["entries_not_explicitly_latest_active"],1)
    def test_sample_unique_host_and_repeatable(self):
        frame=[{"host":f"h{i}.example","url":f"https://h{i}.example/{j}","transport":"streamable-http"} for i in range(20) for j in range(3)]
        a=s.choose_sample(frame,10,17);b=s.choose_sample(list(reversed(frame)),10,17)
        self.assertEqual(a,b)
        self.assertEqual(len({e["host"] for e in a}),10)
    def test_sampling_insufficient_frame_fails(self):
        with self.assertRaises(ValueError): s.choose_sample([],300)
    def test_body_cap_and_sensitive_header_omission(self):
        class Sock:
            def settimeout(self,t): pass
        class Resp:
            status=200
            def __init__(self): self.body=io.BytesIO(b"x"*20000)
            def getheaders(self): return [("Content-Type","text/plain"),("Set-Cookie","test"),("Mcp-Session-Id","test")]
            def read1(self,n): return self.body.read(n)
        class Conn:
            sock=Sock()
            def request(self,*a,**k): pass
            def getresponse(self): return Resp()
            def close(self): pass
        import io
        with patch.object(s.socket,"getaddrinfo",return_value=[(2,1,6,"",("1.1.1.1",443))]), patch.object(s,"PinnedHTTPS",return_value=Conn()):
            r=s.fetch("https://cap.example/mcp","modern")
        self.assertEqual(r["body_bytes"],s.CAP)
        self.assertTrue(r["body_truncated"])
        self.assertEqual(r["omitted_header_names"],["mcp-session-id","set-cookie"])
        self.assertEqual(r["body_sha256"],s.sha(b"x"*s.CAP))

if __name__=="__main__": unittest.main(verbosity=2)
