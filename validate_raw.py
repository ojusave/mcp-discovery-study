#!/usr/bin/env python3
"""Audit captured bytes, sample provenance, features, request bounds, and report totals."""
import argparse, base64, collections, csv, datetime, gzip, hashlib, ipaddress, json, pathlib, random, re
import scanner
def digest(b): return hashlib.sha256(b).hexdigest()
def check(condition,message):
    if not condition: raise AssertionError(message)
def decode_rpc(record):
    text=base64.b64decode(record["body_base64"]).decode("utf-8",errors="replace")
    candidates=[]
    try: candidates.append(json.loads(text))
    except ValueError:
        events=text.replace("\r\n","\n").split("\n\n")
        for event in events:
            data="\n".join(line[5:].lstrip(" ") for line in event.splitlines() if line.startswith("data:"))
            if data:
                try: candidates.append(json.loads(data))
                except ValueError: pass
    for obj in candidates:
        if isinstance(obj,dict) and obj.get("id")==1 and ("result" in obj or "error" in obj): return obj
    return None
def independent_class(r):
    status=r["status"];kind=r["kind"]
    if status is None: return "policy_blocked" if r.get("error_type")=="PolicyError" else "transport_error"
    if status in (401,403): return "http_auth_or_access_challenge"
    if status//100==3: return "redirect"
    h={k.lower():v for k,v in r["headers"]}
    if kind=="sse":
        if status//100==2 and "text/event-stream" in h.get("content-type","").lower(): return "sse_stream_opened"
    else:
        obj=decode_rpc(r)
        if obj and obj.get("jsonrpc")=="2.0" and type(obj.get("id")) is int and obj["id"]==1:
            if isinstance(obj.get("error"),dict): return "jsonrpc_error"
            result=obj.get("result")
            if status//100==2 and isinstance(result,dict) and isinstance(result.get("capabilities"),dict):
                if kind=="modern" and isinstance(result.get("supportedVersions"),list) and len(result["supportedVersions"])>0 and all(type(x) is str for x in result["supportedVersions"]): return "valid_discovery_result"
                if kind=="legacy" and isinstance(result.get("protocolVersion"),str) and isinstance(result.get("serverInfo"),dict):
                    si=result["serverInfo"]
                    if isinstance(si.get("name"),str) and isinstance(si.get("version"),str): return "valid_initialize_result"
    return "other_http_2xx" if status//100==2 else "other_http_error"
def run(directory):
    out=pathlib.Path(directory)
    manifest=json.loads((out/"manifest.json").read_text())
    registry=json.loads((out/"registry-manifest.json").read_text())
    sample=json.loads((out/"sample.json").read_text())
    frame=json.loads((out/"frame.json").read_text())
    rows=[json.loads(l) for l in (out/"observations.jsonl").read_text().splitlines()]
    summary=json.loads((out/"summary.json").read_text())
    check(len(rows)==manifest["sample_size"]==len(sample)==300,"Sample and record counts must equal 300")
    check(len({r["host"] for r in rows})==300,"Duplicate sampled host")
    check(len({r["endpoint_id"] for r in rows})==300,"Duplicate endpoint identifier")
    check(registry["pagination_complete"] is True,"Registry incomplete")
    check(digest((out/"scanner.py").read_bytes())==manifest["scanner_sha256"],"Captured scanner source hash mismatch")
    pages=[]
    previous_cursor=None
    for p in registry["pages"]:
        import urllib.parse
        parameters=urllib.parse.parse_qs(urllib.parse.urlsplit(p["url"]).query)
        check(parameters.get("cursor",[None])[0]==previous_cursor,"Registry cursor chain mismatch")
        check(parameters.get("version")==["latest"],"Registry latest filter missing")
        raw=gzip.decompress((out/"registry"/p["file"]).read_bytes())
        check(digest(raw)==p["sha256_uncompressed"],"Registry raw page checksum mismatch")
        j=json.loads(raw);check(len(j["servers"])==p["entries"],"Registry page count mismatch");pages.append(j)
        previous_cursor=j.get("metadata",{}).get("nextCursor")
    check(not pages[-1].get("metadata",{}).get("nextCursor"),"Final registry page has unconsumed cursor")
    rebuilt,counts=scanner.build_frame(pages)
    check(rebuilt==frame,"Frame does not reconstruct from captured registry")
    check(counts==json.loads((out/"frame-counts.json").read_text()),"Frame denominator mismatch")
    # Independent sample selection from the retained frame.
    rng=random.Random(manifest["seed"])
    groups=collections.defaultdict(list)
    for e in frame: groups[e["host"]].append(e)
    representatives=[]
    for hostname in sorted(groups):
        choices=sorted(groups[hostname],key=lambda e:(e["url"],e["transport"]))
        representatives.append(choices[rng.randrange(len(choices))])
    indices=rng.sample(range(len(representatives)),len(sample))
    expected=[representatives[i] for i in indices]
    check([(r["url"],r["transport"]) for r in expected]==[(r["url"],r["transport"]) for r in sample],"Seeded sample not reproducible")
    by_id={r["endpoint_id"]:r for r in sample}
    class_counts=collections.defaultdict(collections.Counter)
    pairs=collections.Counter()
    capability_counts=collections.Counter()
    direct_counts=collections.Counter()
    unique_requests={}
    audit=[]
    for r in rows:
        e=by_id[r["endpoint_id"]]
        check((r["url"],r["host"],r["transport"])==(e["url"],e["host"],e["transport"]),"Observation not from sampled endpoint")
        check([p["kind"] for p in r["probes"]]==(["sse"] if r["transport"]=="sse" else ["modern","legacy"]),"Probe order or number mismatch")
        feature=scanner.features(r)
        for p in r["probes"]:
            label=independent_class(p)
            check(label==feature[p["kind"]+"_class"],"Independent response classification differs")
            class_counts[p["kind"]][label]+=1
        if r["transport"]=="streamable-http": pairs[(feature["modern_class"],feature["legacy_class"])]+=1
        m=r["metadata"]
        direct_counts["endpoints_challenging_on_any_probe"]+=any(p["status"] in (401,403) for p in r["probes"])
        direct_counts["endpoints_with_401"]+=any(p["status"]==401 for p in r["probes"])
        direct_counts["endpoints_with_403"]+=any(p["status"]==403 for p in r["probes"])
        if m.get("resource_metadata_url"):
            selected=[p for p in m["resource_attempts"] if p["url"]==m["resource_metadata_url"]]
            check(len(selected)==1,"Ambiguous selected resource document")
            prm=json.loads(base64.b64decode(selected[0]["body_base64"]))
            check(selected[0]["status"]==200 and isinstance(prm.get("authorization_servers"),list) and prm["authorization_servers"],"Invalid selected resource metadata")
            check(m["authorization_servers_listed"]==len(prm["authorization_servers"]),"Resource issuer list count differs")
            check(m["selected_issuer"]==prm["authorization_servers"][0],"First issuer selection differs")
            check(m["resource_exact_match"]==(prm.get("resource")==r["url"]),"Resource comparison differs from captured document")
            direct_counts["resource_documents_found"]+=1
            direct_counts["resource_exact_matches"]+=prm.get("resource")==r["url"]
        if m.get("issuer_matched_metadata"):
            matches=[p for p in m["authorization_server_attempts"] if p["url"]==m["authorization_metadata_url"]]
            check(len(matches)==1,"Ambiguous selected authorization metadata")
            document=json.loads(base64.b64decode(matches[0]["body_base64"]))
            check(document["issuer"]==m["selected_issuer"],"Issuer equality fails")
            capability_counts["denominator"]+=1
            capability_counts["cimd"]+=document.get("client_id_metadata_document_supported") is True
            capability_counts["dcr"]+=isinstance(document.get("registration_endpoint"),str) and bool(document["registration_endpoint"])
            capability_counts["s256"]+=isinstance(document.get("code_challenge_methods_supported"),list) and "S256" in document["code_challenge_methods_supported"]
        captures=r["probes"]+m["resource_attempts"]+m["authorization_server_attempts"]
        for p in captures:
            body=base64.b64decode(p["body_base64"],validate=True)
            check(len(body)==p["body_bytes"]<=16384,"Body length/cap mismatch")
            check(digest(body)==p["body_sha256"],"Captured body checksum mismatch")
            check(all(k.lower() not in {"set-cookie","authorization","proxy-authorization","mcp-session-id"} for k,v in p["headers"]),"Disallowed retained header")
            if p["status"] is not None:
                check(not scanner.policy(p["url"]),"Disallowed URL requested")
                check(all(ipaddress.ip_address(a).is_global for a in p["resolved_addresses"]),"Non-public address requested")
            if p.get("request_body") is not None:
                method=p["request_body"]["method"]
                check(method in {"server/discover","initialize"},"Unexpected RPC call")
                check(p["request_headers"]["Mcp-Method"]==method,"Method header mismatch")
            check(not any(k.lower() in {"authorization","cookie","proxy-authorization","mcp-session-id"} for k in p.get("request_headers",{})),"Credential-bearing request")
            unique_requests[(p["url"],p["kind"],p["started_at"])]=p
        audit.append({"endpoint_id":r["endpoint_id"],"transport":r["transport"],"probes":[{"kind":p["kind"],"status":p["status"],"class":independent_class(p),"error_type":p.get("error_type"),"body_preview":base64.b64decode(p["body_base64"]).decode("utf-8",errors="replace")[:500]} for p in r["probes"]],"resource_exact_match":m.get("resource_exact_match"),"issuer_matched_metadata":m.get("issuer_matched_metadata")})
    for name in ("endpoints_challenging_on_any_probe","endpoints_with_401","endpoints_with_403","resource_documents_found","resource_exact_matches"):
        check(direct_counts[name]==summary[name],"Raw source aggregate mismatch: "+name)
    for kind in ("modern","legacy","sse"):
        check(dict(class_counts[kind])==summary["probes"][kind]["classes"],"Aggregate class total differs from independent replay")
    check({(r["modern"],r["legacy"]):r["n"] for r in summary["paired_response_matrix"]}==dict(pairs),"Paired response table mismatch")
    for k in ("denominator","cimd","dcr","s256"): check(capability_counts[k]==summary["capabilities_among_matched_metadata"][k],"Capability count mismatch")
    times=collections.defaultdict(list)
    for p in unique_requests.values():
        if p.get("resolved_addresses"):
            times[scanner.host(p["url"])].append(datetime.datetime.fromisoformat(p["started_at"]).timestamp())
    minimum=None
    for hostname,starts in times.items():
        starts.sort()
        for a,b in zip(starts,starts[1:]):
            diff=b-a
            minimum=diff if minimum is None else min(minimum,diff)
            check(diff>=.99,"Per-host request spacing violated")
    with (out/"public"/"observations.csv").open() as f: public=list(csv.DictReader(f))
    check(len(public)==300,"Public CSV row count mismatch")
    check(set(public[0])==set(scanner.FIELDS),"Public CSV has unexpected identifiers or fields")
    for actual,original in zip(public,rows):
        expected=scanner.features(original)
        check(actual=={k:"" if v is None else str(v) for k,v in expected.items()},"CSV row differs from source")
    for line in (out/"SHA256SUMS").read_text().splitlines():
        checksum,name=line.split("  ",1)
        check(digest((out/name).read_bytes())==checksum,"Package checksum mismatch: "+name)
    report={"status":"PASS","validated_at":scanner.utc(),"observations":len(rows),"registry_pages":len(pages),"registry_entries":sum(len(p["servers"]) for p in pages),"unique_http_attempts":len(unique_requests),"independently_reclassified_probes":sum(len(r["probes"]) for r in rows),"minimum_observed_same_host_spacing_seconds":minimum,"checks":["registry byte hashes and complete cursor chain","captured scanner source hash","resource metadata replay and exact resource comparison","frame reconstruction from registry","seeded sample independently reconstructed","300 distinct sampled hosts and complete observation coverage","all response-byte hashes and body caps","public-address and credential-free request constraints","independent JSON/SSE response reclassification","independent advertised capability recount from raw metadata","paired-response matrix recount","CSV/source equality","all package checksums"],"limitation":"Validates retained observations and calculations; does not prove authentication enforcement, authorization correctness, tools exposure, or population representativeness."}
    scanner.dump(out/"validation.json",report)
    for i in range(0,len(audit),25): scanner.dump(out/"audit"/f"batch-{i//25:02d}.json",audit[i:i+25])
    scanner.checksums(out)
    print("VALIDATION_REPORT "+json.dumps(report,separators=(",",":")),flush=True)
if __name__=="__main__":
    parser=argparse.ArgumentParser();parser.add_argument("directory");run(parser.parse_args().directory)
