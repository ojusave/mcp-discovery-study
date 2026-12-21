#!/usr/bin/env python3
"""Bounded, credential-free MCP discovery measurement. Python standard library only."""
import argparse, base64, collections, concurrent.futures, csv, datetime, gzip, hashlib
import http.client, io, ipaddress, json, os, pathlib, random, re, socket, ssl, sys, threading, time
import urllib.parse, urllib.request, shutil

VERSION="1.0.2"
MODERN="2026-07-28"
LEGACY="2025-11-25"
SEED=20261220
UA="OjusSave-MCP-Metadata-Study/1.0 (+https://github.com/ojusave; contact: ojusave@gmail.com)"
REGISTRY="https://registry.modelcontextprotocol.io/v0/servers"
CAP=16384
TIMEOUT=10
LOCK=threading.Lock()
HOST_LOCKS={}
LAST_START={}
CACHE={}
CACHE_LOCK=threading.Lock()

def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()
def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",",":"), ensure_ascii=False)
def sha(data):
    return hashlib.sha256(data).hexdigest()
def dump(path,obj):
    pathlib.Path(path).parent.mkdir(parents=True,exist_ok=True)
    pathlib.Path(path).write_text(json.dumps(obj,indent=2,ensure_ascii=False)+"\n")
def policy(url):
    try:
        p=urllib.parse.urlsplit(url)
        if p.scheme!="https": return "non_https"
        if not p.hostname: return "missing_host"
        if p.username is not None or p.password is not None: return "userinfo"
        if p.port not in (None,443): return "nonstandard_port"
        if p.query: return "query"
        if p.fragment: return "fragment"
        if re.search(r"[{}\s\x00-\x1f\x7f]",url): return "template_or_whitespace"
        p.hostname.encode("idna")
        url.encode("ascii")
        return None
    except (ValueError,UnicodeError,TypeError): return "invalid_url"
def host(url):
    return urllib.parse.urlsplit(url).hostname.lower()
def origin(url):
    p=urllib.parse.urlsplit(url)
    return p.scheme+"://"+p.netloc
def request_body(kind):
    if kind=="modern":
        return {"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{
            "io.modelcontextprotocol/protocolVersion":MODERN,
            "io.modelcontextprotocol/clientInfo":{"name":"ojus-mcp-metadata-study","version":VERSION},
            "io.modelcontextprotocol/clientCapabilities":{}}}}
    if kind=="legacy":
        return {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":LEGACY,
            "capabilities":{},"clientInfo":{"name":"ojus-mcp-metadata-study","version":VERSION}}}
    return None
def header_map(response):
    d=collections.defaultdict(list)
    for k,v in response.get("headers",[]): d[k.lower()].append(v)
    return {k:", ".join(v) for k,v in d.items()}
def bytes_of(response):
    return base64.b64decode(response.get("body_base64",""),validate=True)
def json_body(response):
    try: return json.loads(bytes_of(response).decode("utf-8"))
    except (ValueError,UnicodeError): return None
def rpc_body(response):
    b=bytes_of(response).decode("utf-8",errors="replace")
    try:
        x=json.loads(b)
        return x if isinstance(x,dict) else None
    except ValueError: pass
    for event in re.split(r"\r?\n\r?\n",b):
        lines=[l[5:].lstrip(" ") for l in event.splitlines() if l.startswith("data:")]
        if not lines: continue
        try: x=json.loads("\n".join(lines))
        except ValueError: continue
        if isinstance(x,dict) and x.get("id")==1 and ("result" in x or "error" in x): return x
    return None
def classify(response,kind):
    status=response.get("status")
    if status is None: return "policy_blocked" if response.get("error_type")=="PolicyError" else "transport_error"
    if status in (401,403): return "http_auth_or_access_challenge"
    if 300<=status<400: return "redirect"
    x=rpc_body(response)
    if kind=="sse":
        if 200<=status<300 and "text/event-stream" in header_map(response).get("content-type","").lower():
            return "sse_stream_opened"
        return "other_http_2xx" if 200<=status<300 else "other_http_error"
    if x and x.get("jsonrpc")=="2.0" and type(x.get("id")) is int and x.get("id")==1:
        if isinstance(x.get("error"),dict): return "jsonrpc_error"
        result=x.get("result")
        if 200<=status<300 and isinstance(result,dict):
            if kind=="modern" and isinstance(result.get("supportedVersions"),list) and result["supportedVersions"] and all(isinstance(v,str) for v in result["supportedVersions"]) and isinstance(result.get("capabilities"),dict):
                return "valid_discovery_result"
            if kind=="legacy" and isinstance(result.get("protocolVersion"),str) and isinstance(result.get("capabilities"),dict) and isinstance(result.get("serverInfo"),dict) and isinstance(result["serverInfo"].get("name"),str) and isinstance(result["serverInfo"].get("version"),str):
                return "valid_initialize_result"
    return "other_http_2xx" if 200<=status<300 else "other_http_error"

def ordered_addresses(addresses):
    return sorted(set(addresses),key=lambda address:(ipaddress.ip_address(address).version!=4,address))

class PolicyError(Exception): pass
class PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self,hostname,address,timeout):
        super().__init__(hostname,443,timeout=timeout,context=ssl.create_default_context())
        self.address=address
    def connect(self):
        sock=socket.create_connection((self.address,443),self.timeout)
        self.sock=self._context.wrap_socket(sock,server_hostname=self.host)

def fetch(url,kind="metadata"):
    reason=policy(url)
    start=utc()
    record={"url":url,"kind":kind,"started_at":start,"method":"GET" if kind in ("sse","metadata") else "POST","status":None,"headers":[],"body_base64":"","body_sha256":sha(b""),"body_bytes":0,"body_truncated":False,"body_complete":False}
    if reason:
        record.update(error_type="PolicyError",error=reason,finished_at=utc(),elapsed_seconds=0)
        return record
    hostname=host(url)
    with LOCK: lock=HOST_LOCKS.setdefault(hostname,threading.Lock())
    with lock:
        delay=max(0,1-(time.monotonic()-LAST_START.get(hostname,-1e9)))
        if delay: time.sleep(delay)
        LAST_START[hostname]=time.monotonic()
        t0=time.monotonic()
        record["started_at"]=utc()
        conn=None
        body=bytearray()
        try:
            addresses=ordered_addresses(x[4][0] for x in socket.getaddrinfo(hostname,443,type=socket.SOCK_STREAM))
            if not addresses or any(not ipaddress.ip_address(a).is_global for a in addresses):
                raise PolicyError("DNS includes non-public address")
            record["resolved_addresses"]=addresses
            record["connected_address"]=addresses[0]
            conn=PinnedHTTPS(hostname,addresses[0],TIMEOUT)
            payload=request_body(kind)
            headers={"User-Agent":UA,"Accept":"application/json, text/event-stream" if kind in ("modern","legacy") else ("text/event-stream" if kind=="sse" else "application/json"),"Accept-Encoding":"identity","Connection":"close"}
            if payload is not None:
                headers.update({"Content-Type":"application/json","MCP-Protocol-Version":MODERN if kind=="modern" else LEGACY,"Mcp-Method":payload["method"]})
            record["request_headers"]=headers
            record["request_body"]=payload
            path=urllib.parse.urlsplit(url).path or "/"
            conn.request(record["method"],path,body=canonical(payload).encode() if payload is not None else None,headers=headers)
            response=conn.getresponse()
            record["status"]=response.status
            omitted={"set-cookie","authorization","proxy-authorization","mcp-session-id"}
            record["headers"]=[[k,v] for k,v in response.getheaders() if k.lower() not in omitted]
            record["omitted_header_names"]=sorted({k.lower() for k,v in response.getheaders() if k.lower() in omitted})
            while len(body)<=CAP:
                remaining=TIMEOUT-(time.monotonic()-t0)
                if remaining<=0:
                    record["read_stop"]="time_cap"
                    break
                if conn.sock: conn.sock.settimeout(max(.05,remaining))
                chunk=response.read1(min(4096,CAP+1-len(body)))
                if not chunk:
                    record["body_complete"]=True
                    record["read_stop"]="eof"
                    break
                body.extend(chunk)
                if "text/event-stream" in header_map(record).get("content-type","").lower():
                    temp=dict(record,body_base64=base64.b64encode(body).decode())
                    if kind in ("modern","legacy") and rpc_body(temp) is not None:
                        record["read_stop"]="final_rpc_received"
                        break
                    if kind=="sse" and re.search(br"event:\s*endpoint\r?\n",body):
                        record["read_stop"]="sse_endpoint_event"
                        break
            if len(body)>CAP:
                record["body_truncated"]=True
                record["read_stop"]="byte_cap"
                del body[CAP:]
        except Exception as e:
            record["error_type"]=type(e).__name__
            record["error"]=str(e)[:1000]
            if record["status"] is not None: record["read_stop"]="read_error"
        finally:
            if conn is not None: conn.close()
        record.update(body_base64=base64.b64encode(body).decode(),body_sha256=sha(body),body_bytes=len(body),finished_at=utc(),elapsed_seconds=round(time.monotonic()-t0,6))
        return record

def metadata_fetch(url,fetcher=fetch):
    # A shared result is recorded in every affected endpoint, with the original timestamp.
    with CACHE_LOCK:
        if url not in CACHE: CACHE[url]=fetcher(url,"metadata")
        return CACHE[url]

def resource_candidates(url,challenge):
    # Quoted-string parsing handles escaped quotation marks, plus token values.
    values=[]
    for match in re.finditer(r'\bresource_metadata\s*=\s*(?:"((?:\\.|[^"\\])*)"|([^,\s]+))',challenge,re.I):
        values.append(re.sub(r"\\(.)",r"\1",match.group(1)) if match.group(1) is not None else match.group(2))
    if values: return list(dict.fromkeys(values)), "www_authenticate"
    p=urllib.parse.urlsplit(url)
    paths=[origin(url)+"/.well-known/oauth-protected-resource"+p.path.rstrip("/"),origin(url)+"/.well-known/oauth-protected-resource"]
    return list(dict.fromkeys(paths)),"well_known"

def as_candidates(issuer):
    p=urllib.parse.urlsplit(issuer)
    root=origin(issuer)
    path=p.path
    urls=[root+"/.well-known/oauth-authorization-server"+path,root+"/.well-known/openid-configuration"+path]
    if path: urls.append(issuer.rstrip("/")+"/.well-known/openid-configuration")
    return list(dict.fromkeys(urls))

def collect_metadata(url,probes,fetcher=fetch):
    challenges=[r for r in probes if r.get("status") in (401,403)]
    if not challenges: return {"attempted":False,"resource_attempts":[],"authorization_server_attempts":[]}
    challenge=", ".join(header_map(r).get("www-authenticate","") for r in challenges)
    candidates,source=resource_candidates(url,challenge)
    result={"attempted":True,"challenge_header_present":bool(challenge),"resource_metadata_parameter_present":source=="www_authenticate","scope_parameter_present":bool(re.search(r"\bscope\s*=",challenge,re.I)),"discovery_source":source,"resource_attempts":[],"authorization_server_attempts":[]}
    prm=None
    for candidate in candidates[:3]:
        r=metadata_fetch(candidate,fetcher)
        result["resource_attempts"].append(r)
        j=json_body(r)
        if r.get("status")==200 and isinstance(j,dict) and isinstance(j.get("authorization_servers"),list) and j["authorization_servers"] and all(isinstance(x,str) for x in j["authorization_servers"]):
            prm=j
            result["resource_metadata_url"]=candidate
            result["resource"]=j.get("resource")
            result["resource_exact_match"]=j.get("resource")==url
            result["authorization_servers_listed"]=len(j["authorization_servers"])
            break
    if prm is None: return result
    issuer=prm["authorization_servers"][0]
    result["selected_issuer"]=issuer
    if policy(issuer):
        result["issuer_policy_exclusion"]=policy(issuer)
        return result
    for candidate in as_candidates(issuer):
        r=metadata_fetch(candidate,fetcher)
        result["authorization_server_attempts"].append(r)
        j=json_body(r)
        if r.get("status")==200 and isinstance(j,dict):
            result.setdefault("issuer_comparisons",[]).append({"url":candidate,"matches":j.get("issuer")==issuer})
            if j.get("issuer")!=issuer: continue
            result["issuer_matched_metadata"]=True
            result["authorization_metadata_url"]=candidate
            result["pkce_s256_advertised"]=isinstance(j.get("code_challenge_methods_supported"),list) and "S256" in j["code_challenge_methods_supported"]
            result["cimd_advertised"]=j.get("client_id_metadata_document_supported") is True
            result["dcr_advertised"]=isinstance(j.get("registration_endpoint"),str) and bool(j["registration_endpoint"])
            result["authorization_endpoint_present"]=isinstance(j.get("authorization_endpoint"),str) and bool(j["authorization_endpoint"])
            result["token_endpoint_present"]=isinstance(j.get("token_endpoint"),str) and bool(j["token_endpoint"])
            break
    return result

def inspect_endpoint(item,fetcher=fetch):
    probes=[fetcher(item["url"],"sse")] if item["transport"]=="sse" else [fetcher(item["url"],"modern"),fetcher(item["url"],"legacy")]
    return {"endpoint_id":item["endpoint_id"],"host":item["host"],"url":item["url"],"transport":item["transport"],"required_headers_declared":item["required_headers_declared"],"probes":probes,"metadata":collect_metadata(item["url"],probes,fetcher)}

def build_frame(pages):
    rows=collections.Counter()
    endpoints={}
    for page in pages:
        for entry in page.get("servers",[]):
            rows["registry_entries"]+=1
            server=entry.get("server",{})
            official=entry.get("_meta",{}).get("io.modelcontextprotocol.registry/official",{})
            if official.get("status")!="active" or official.get("isLatest") is not True:
                rows["entries_not_explicitly_latest_active"]+=1
                continue
            rows["latest_active_entries"]+=1
            for remote in server.get("remotes",[]):
                rows["remote_declarations"]+=1
                url=remote.get("url")
                transport=remote.get("type")
                if transport not in ("streamable-http","sse"):
                    rows["excluded_transport_declarations"]+=1
                    continue
                reason=policy(url)
                if reason:
                    rows["excluded_"+reason+"_declarations"]+=1
                    continue
                key=(url,transport)
                rec=endpoints.setdefault(key,{"url":url,"transport":transport,"host":host(url),"registry_names":[],"required_headers_declared":False,"registry_declarations":0})
                rec["registry_declarations"]+=1
                rec["registry_names"].append(server.get("name",""))
                rec["required_headers_declared"] |= any(h.get("isRequired") is True for h in remote.get("headers",[]) if isinstance(h,dict))
    frame=sorted(endpoints.values(),key=lambda e:(e["host"],e["url"],e["transport"]))
    for e in frame: e["registry_names"]=sorted(set(e["registry_names"]))
    rows["eligible_distinct_url_transport_pairs"]=len(frame)
    rows["eligible_distinct_urls"]=len({e["url"] for e in frame})
    rows["eligible_hosts"]=len({e["host"] for e in frame})
    rows["eligible_pairs_declaring_required_headers"]=sum(e["required_headers_declared"] for e in frame)
    return frame,dict(sorted(rows.items()))

def choose_sample(frame,n=300,seed=SEED):
    by_host=collections.defaultdict(list)
    for e in frame: by_host[e["host"]].append(e)
    rng=random.Random(seed)
    one=[rng.choice(sorted(by_host[h],key=lambda e:(e["url"],e["transport"]))) for h in sorted(by_host)]
    selected=rng.sample(one,n)
    for i,e in enumerate(selected):
        e=dict(e)
        e["endpoint_id"]="E"+str(i+1).zfill(4)
        selected[i]=e
    return selected

def fetch_registry(out):
    directory=pathlib.Path(out)/"registry"
    directory.mkdir(parents=True,exist_ok=True)
    pages=[]
    log=[]
    cursor=None
    seen=set()
    started=utc()
    for i in range(5000):
        params={"version":"latest","limit":100}
        if cursor: params["cursor"]=cursor
        url=REGISTRY+"?"+urllib.parse.urlencode(params)
        t0=time.monotonic()
        req=urllib.request.Request(url,headers={"User-Agent":UA,"Accept":"application/json","Accept-Encoding":"identity"})
        with urllib.request.urlopen(req,timeout=45) as response:
            raw=response.read(32*1024*1024+1)
            if len(raw)>32*1024*1024: raise RuntimeError("Registry page exceeded 32 MiB cap")
            if response.status!=200: raise RuntimeError("Registry non-200 response")
        j=json.loads(raw)
        if not isinstance(j.get("servers"),list): raise RuntimeError("Registry schema mismatch")
        name=f"page-{i:04d}.json.gz"
        (directory/name).write_bytes(gzip.compress(raw,mtime=0))
        log.append({"file":name,"url":url,"fetched_at":utc(),"bytes":len(raw),"sha256_uncompressed":sha(raw),"entries":len(j["servers"]),"metadata":j.get("metadata",{})})
        pages.append(j)
        next_cursor=j.get("metadata",{}).get("nextCursor")
        if i%10==0: print("REGISTRY_PROGRESS "+json.dumps({"pages":i+1,"entries":sum(p["entries"] for p in log)}),flush=True)
        if not next_cursor: break
        if next_cursor in seen: raise RuntimeError("Repeated registry cursor")
        seen.add(next_cursor)
        cursor=next_cursor
        time.sleep(max(0,.5-(time.monotonic()-t0)))
    else: raise RuntimeError("Registry pagination exceeded safety limit")
    dump(pathlib.Path(out)/"registry-manifest.json",{"started_at":started,"finished_at":utc(),"pagination_complete":True,"pages":log})
    return pages

FIELDS=["endpoint_id","transport","required_headers_declared","modern_status","modern_class","legacy_status","legacy_class","sse_status","sse_class","challenge_any","challenge_401_any","challenge_403_any","resource_document_found","resource_exact_match","authorization_servers_listed","issuer_matched_metadata","cimd_advertised","dcr_advertised","pkce_s256_advertised","modern_body_truncated","legacy_body_truncated","sse_body_truncated"]

def features(record):
    d={"endpoint_id":record["endpoint_id"],"transport":record["transport"],"required_headers_declared":record["required_headers_declared"]}
    for p in record["probes"]:
        k=p["kind"]; d[k+"_status"]=p.get("status"); d[k+"_class"]=classify(p,k); d[k+"_body_truncated"]=p["body_truncated"]
    d["challenge_any"]=any(p.get("status") in (401,403) for p in record["probes"])
    d["challenge_401_any"]=any(p.get("status")==401 for p in record["probes"])
    d["challenge_403_any"]=any(p.get("status")==403 for p in record["probes"])
    m=record["metadata"]
    d["resource_document_found"]="resource_metadata_url" in m
    for k in ("resource_exact_match","authorization_servers_listed","issuer_matched_metadata","cimd_advertised","dcr_advertised","pkce_s256_advertised"):
        d[k]=m.get(k)
    return {k:d.get(k) for k in FIELDS}

def summarize(records):
    f=[features(r) for r in records]
    bykind={}
    for kind in ("modern","legacy","sse"):
        rows=[x for x in f if x[kind+"_class"] is not None]
        bykind[kind]={"n":len(rows),"classes":dict(sorted(collections.Counter(x[kind+"_class"] for x in rows).items())),"http_statuses":dict(sorted(collections.Counter(str(x[kind+"_status"]) for x in rows).items()))}
    http=[x for x in f if x["transport"]=="streamable-http"]
    matrix=collections.Counter((x["modern_class"],x["legacy_class"]) for x in http)
    matched=[x for x in f if x["issuer_matched_metadata"]]
    return {"n":len(f),"transport_counts":dict(collections.Counter(x["transport"] for x in f)),"probes":bykind,
        "paired_response_matrix":[{"modern":k[0],"legacy":k[1],"n":v} for k,v in sorted(matrix.items())],
        "endpoints_challenging_on_any_probe":sum(x["challenge_any"] for x in f),
        "endpoints_with_401":sum(x["challenge_401_any"] for x in f),
        "endpoints_with_403":sum(x["challenge_403_any"] for x in f),
        "resource_documents_found":sum(x["resource_document_found"] for x in f),
        "resource_exact_matches":sum(x["resource_exact_match"] is True for x in f),
        "issuer_matched_metadata_endpoints":len(matched),
        "unique_selected_issuers_with_matched_metadata":len({r["metadata"]["selected_issuer"] for r in records if r["metadata"].get("issuer_matched_metadata")}),
        "capabilities_among_matched_metadata":{"denominator":len(matched),"cimd":sum(x["cimd_advertised"] is True for x in matched),"dcr":sum(x["dcr_advertised"] is True for x in matched),"s256":sum(x["pkce_s256_advertised"] is True for x in matched)},
        "metadata_registration_cross_tab":dict(sorted(collections.Counter("both" if x["cimd_advertised"] and x["dcr_advertised"] else "cimd_only" if x["cimd_advertised"] else "dcr_only" if x["dcr_advertised"] else "neither" for x in matched).items())),
        "required_header_declarations":sum(x["required_headers_declared"] for x in f),
        "capped_probe_bodies":sum(p["body_truncated"] for r in records for p in r["probes"])}

def analyze(out):
    out=pathlib.Path(out)
    records=[json.loads(l) for l in (out/"observations.jsonl").read_text().splitlines()]
    summary=summarize(records)
    dump(out/"summary.json",summary)
    public=out/"public"
    public.mkdir(exist_ok=True)
    with (public/"observations.csv").open("w",newline="") as f:
        writer=csv.DictWriter(f,fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(features(r) for r in records)
    dump(public/"summary.json",summary)
    return summary

def checksums(out):
    out=pathlib.Path(out)
    lines=[]
    for p in sorted(out.rglob("*")):
        if p.is_file() and p.name!="SHA256SUMS": lines.append(sha(p.read_bytes())+"  "+str(p.relative_to(out)))
    (out/"SHA256SUMS").write_text("\n".join(lines)+"\n")

def run(out,n,seed,frame_source=None):
    out=pathlib.Path(out)
    if out.exists() and any(out.iterdir()): raise RuntimeError("Refuse to overwrite an existing run")
    out.mkdir(parents=True,exist_ok=True)
    started=utc()
    if frame_source:
        source=pathlib.Path(frame_source)
        shutil.copytree(source/"registry",out/"registry")
        shutil.copyfile(source/"registry-manifest.json",out/"registry-manifest.json")
        frame=json.loads((source/"frame.json").read_text())
        counts=json.loads((source/"frame-counts.json").read_text())
    else:
        pages=fetch_registry(out)
        frame,counts=build_frame(pages)
    dump(out/"frame.json",frame); dump(out/"frame-counts.json",counts)
    selected=choose_sample(frame,n,seed)
    dump(out/"sample.json",selected)
    print("FRAME_SUMMARY "+canonical(counts),flush=True)
    source=pathlib.Path(__file__).read_bytes()
    (out/"scanner.py").write_bytes(source)
    manifest={"study_id":"mcp-discovery-"+datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d")+"-seed"+str(seed),"started_at":started,"seed":seed,"sample_size":n,"scanner_version":VERSION,"scanner_sha256":sha(source),"python":sys.version,"github_commit":os.getenv("GITHUB_SHA"),"github_run_id":os.getenv("GITHUB_RUN_ID"),"github_repository":os.getenv("GITHUB_REPOSITORY"),"user_agent":UA,"timeout_seconds":TIMEOUT,"body_cap_bytes":CAP,"concurrency":10,"minimum_seconds_between_requests_per_host":1,"modern_protocol":MODERN,"legacy_protocol":LEGACY,"retry_policy":"none","redirect_policy":"not followed","credentials":"none","tools_or_resource_calls":"none","first_authorization_server_only":True,"metadata_cache":"shared per URL; original response and timestamp reused","eligibility":"explicitly latest active registry entries; streamable-http or sse; HTTPS port 443; ASCII URL; no query, userinfo, fragment, template or whitespace; DNS public-address check before connection","sampling":"sort hosts; choose one sorted endpoint uniformly per host with random.Random(seed); sample 300 hosts without replacement","response_capture":"up to 16384 body bytes with exact SHA256 and base64; Set-Cookie, Authorization, Proxy-Authorization and MCP-Session-Id headers omitted; no returned credentials are reused"}
    manifest["address_selection"]="Prefer IPv4 when available; otherwise first sorted IPv6 address. All DNS answers must remain public. No address retries."
    manifest["registry_source_run"]=str(frame_source) if frame_source else None
    dump(out/"manifest.json",manifest)
    records=[]
    with (out/"observations.jsonl").open("w") as f:
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
            futures={executor.submit(inspect_endpoint,item):item for item in selected}
            for future in concurrent.futures.as_completed(futures):
                record=future.result()
                records.append(record)
                f.write(canonical(record)+"\n"); f.flush()
                if len(records)%25==0: print("SCAN_PROGRESS "+str(len(records)),flush=True)
    records.sort(key=lambda r:r["endpoint_id"])
    (out/"observations.jsonl").write_text("".join(canonical(r)+"\n" for r in records))
    manifest["finished_at"]=utc()
    dump(out/"manifest.json",manifest)
    summary=analyze(out)
    checksums(out)
    print("STUDY_SUMMARY "+canonical(summary),flush=True)

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("command",choices=["run","probe-saved-frame","analyze","checksums"])
    parser.add_argument("--out",required=True)
    parser.add_argument("--n",type=int,default=300)
    parser.add_argument("--seed",type=int,default=SEED)
    parser.add_argument("--frame-source")
    args=parser.parse_args()
    if args.command=="run": run(args.out,args.n,args.seed)
    elif args.command=="probe-saved-frame":
        if not args.frame_source: parser.error("--frame-source required")
        run(args.out,args.n,args.seed,args.frame_source)
    elif args.command=="analyze": print(canonical(analyze(args.out)))
    else: checksums(args.out)
