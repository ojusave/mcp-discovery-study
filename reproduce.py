#!/usr/bin/env python3
"""Recompute all published aggregate counts from the anonymous CSV, offline."""
import collections,csv,json,pathlib,sys
root=pathlib.Path(__file__).parent
with (root/"observations.csv").open(newline="") as f: rows=list(csv.DictReader(f))
summary=json.loads((root/"summary.json").read_text())
assert len(rows)==summary["n"]==300
assert len({r["endpoint_id"] for r in rows})==300
def truth(value): return value=="True"
assert dict(collections.Counter(r["transport"] for r in rows))==summary["transport_counts"]
for kind in ["modern","legacy","sse"]:
    subset=[r for r in rows if r[kind+"_class"]]
    assert len(subset)==summary["probes"][kind]["n"]
    assert dict(collections.Counter(r[kind+"_class"] for r in subset))==summary["probes"][kind]["classes"]
    statuses=dict(collections.Counter(r[kind+"_status"] or "None" for r in subset))
    assert statuses==summary["probes"][kind]["http_statuses"]
paired=collections.Counter((r["modern_class"],r["legacy_class"]) for r in rows if r["transport"]=="streamable-http")
assert dict(paired)=={(r["modern"],r["legacy"]):r["n"] for r in summary["paired_response_matrix"]}
mapping={"endpoints_challenging_on_any_probe":"challenge_any","endpoints_with_401":"challenge_401_any","endpoints_with_403":"challenge_403_any","resource_documents_found":"resource_document_found","resource_exact_matches":"resource_exact_match","issuer_matched_metadata_endpoints":"issuer_matched_metadata","required_header_declarations":"required_headers_declared"}
for target,column in mapping.items():
    assert sum(truth(r[column]) for r in rows)==summary[target],target
matched=[r for r in rows if truth(r["issuer_matched_metadata"])]
cap=summary["capabilities_among_matched_metadata"]
assert len(matched)==cap["denominator"]
for name,column in {"cimd":"cimd_advertised","dcr":"dcr_advertised","s256":"pkce_s256_advertised"}.items():
    assert sum(truth(r[column]) for r in matched)==cap[name],name
cross=collections.Counter("both" if truth(r["cimd_advertised"]) and truth(r["dcr_advertised"]) else "cimd_only" if truth(r["cimd_advertised"]) else "dcr_only" if truth(r["dcr_advertised"]) else "neither" for r in matched)
assert dict(cross)==summary["metadata_registration_cross_tab"]
assert sum(truth(r[k+"_body_truncated"]) for r in rows for k in ["modern","legacy","sse"])==summary["capped_probe_bodies"]
print(json.dumps({"status":"PASS","rows":len(rows),"checks":"all anonymous-CSV aggregate counts, status totals, paired outcomes and capability counts"},indent=2))
