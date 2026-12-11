#!/usr/bin/env python3
"""Sula Bio Standard 1.0 independent Reader-L1 verifier (pure Python stdlib)."""
import base64, datetime, hashlib, ipaddress, json, os, pathlib, re, stat, struct, subprocess, sys, tempfile, unicodedata, urllib.parse
MAX_SAFE, RE_FMT = 9007199254740991, re.compile(rb"\Asula-bio/format read=(0|[1-9][0-9]{0,8}) write=(0|[1-9][0-9]{0,8})\n\Z")
RE_EID2, RE_DIG, RE_HEX32, RE_HEX64 = re.compile(r"\Ae2[a-z2-7]{32}\Z"), re.compile(r"\Asha256:[0-9a-f]{64}\Z"), re.compile(r"\A[0-9a-f]{32}\Z"), re.compile(r"\A[0-9a-f]{64}\Z")
RE_UTC, RE_RDNS, RE_FP, RE_GIT = re.compile(r"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z\Z"), re.compile(r"\A[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+:.+\Z"), re.compile(r"\ASHA256:[A-Za-z0-9+/=]{32,64}\Z"), re.compile(r"\A(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
KINDS, REASONS = {"project", "directory", "machine", "server", "volume", "device", "object", "person", "signal-source", "custom"}, {"secret_leak", "pii_gdpr", "reattribution", "policy", "user_request"}
NON_ENV, DOS_RES = {"content_meta", "erased", "salt", "seal", "sig"}, {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}
class BioErr(Exception):
    def __init__(self, code, msg=""): super().__init__(f"{code}: {msg}" if msg else code); self.code = code
def req(c, code, m=""):
    if not c: raise BioErr(code, m)
frame, b32, dhash = (lambda *ps: b"".join(struct.pack(">Q", len(p)) + p for p in ps)), (lambda d: base64.b32encode(d).decode("ascii").lower().rstrip("=")), (lambda tag, *ps: hashlib.sha256(frame(tag.encode(), *ps)).hexdigest())
is_ascii, is_int, is_sline, fp_slug = (lambda k: all(0x20 <= ord(c) <= 0x7E for c in k)), (lambda x: type(x) is int), (lambda s, lim: isinstance(s, str) and s.strip() != "" and len(s.encode("utf-8")) <= lim and not any(c in s for c in "\n\r\x00")), (lambda fp: "sha256-" + fp.strip().removeprefix("SHA256:").replace("/", "_").replace("+", "-").replace(":", "_").replace("=", ""))
def valid_utc(s):
    if not isinstance(s, str) or not RE_UTC.match(s): return False
    try: datetime.datetime.strptime(s[:-1].partition(".")[0], "%Y-%m-%dT%H:%M:%S"); return True
    except ValueError: return False
def _utf8_chk(x):
    if isinstance(x, str):
        try: x.encode("utf-8")
        except UnicodeEncodeError: raise BioErr("E_CANON_NONCANONICAL", "surrogate")
    elif isinstance(x, list): [_utf8_chk(i) for i in x]
    elif isinstance(x, dict): [_utf8_chk(k) or _utf8_chk(v) for k, v in x.items()]
def jcs_parse(raw, env=True):
    b = raw.encode() if isinstance(raw, str) else raw; req(not b.startswith(b"\xef\xbb\xbf"), "E_CANON_NONCANONICAL", "BOM")
    try: text = b.decode("utf-8")
    except UnicodeDecodeError as e: raise BioErr("E_CANON_NONCANONICAL", str(e))
    def hook(pairs):
        d = {}
        for k, v in pairs: req(k not in d, "E_CANON_DUPLICATE_KEY", k); req(not env or is_ascii(k), "E_CANON_NONCANONICAL"); d[k] = v
        return d
    s_int = lambda s: (req(s != "-0" and -MAX_SAFE <= (n := int(s)) <= MAX_SAFE, "E_CANON_FLOAT_FORBIDDEN"), n)[1]
    try: val = json.loads(text, parse_float=lambda s: req(False, "E_CANON_FLOAT_FORBIDDEN", s), parse_int=s_int, parse_constant=lambda s: req(False, "E_CANON_FLOAT_FORBIDDEN", s), object_pairs_hook=hook)
    except BioErr: raise
    except Exception as e: raise BioErr("E_CANON_NONCANONICAL", str(e))
    _utf8_chk(val); return val
def jcs(v, env=True):
    if v is None or isinstance(v, bool): return "null" if v is None else ("true" if v else "false")
    if isinstance(v, int): req(-MAX_SAFE <= v <= MAX_SAFE, "E_CANON_FLOAT_FORBIDDEN"); return str(v)
    req(not isinstance(v, float), "E_CANON_FLOAT_FORBIDDEN")
    if isinstance(v, (str, list)): return json.dumps(v, ensure_ascii=False) if isinstance(v, str) else "[" + ",".join(jcs(x, env) for x in v) + "]"
    req(isinstance(v, dict), "E_CANON_NONCANONICAL"); ks = sorted(v, key=lambda s: s.encode("utf-16-be")); req(not env or all(is_ascii(k) for k in ks), "E_CANON_NONCANONICAL")
    return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + jcs(v[k], env) for k in ks) + "}"
def check_format(raw, sr=1, sw=1, write=False):
    req(raw is not None, "E_FORMAT_TOO_OLD"); m = RE_FMT.match(raw.encode() if isinstance(raw, str) else raw); req(m, "E_FORMAT_INVALID")
    rv, wv = int(m.group(1)), int(m.group(2)); req(rv >= 1 and wv >= 1, "E_FORMAT_TOO_OLD"); req(rv <= sr, "E_FORMAT_TOO_NEW")
    ro = wv > sw; req(not (write and ro), "E_FORMAT_READONLY_DOWNGRADE"); return {"read": rv, "write": wv, "read_only": ro}
def scan_unicode(s):
    out, tags = [], set()
    for ch in s:
        cp = ord(ch); cls = ("unicode-tags" if 0xE0000 <= cp <= 0xE007F else "bidi-controls" if cp == 0x061C or 0x200E <= cp <= 0x200F or 0x202A <= cp <= 0x202E or 0x2066 <= cp <= 0x2069 else "zero-width" if 0x200B <= cp <= 0x200D or 0x2060 <= cp <= 0x2064 or cp == 0xFEFF else "variation-selectors" if 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF else None)
        (tags.add(cls), out.append(f"[U+{cp:04X}]")) if cls else out.append(ch)
    return "".join(out), sorted(tags)
def topo_dag(pmap, cyc_err):
    indeg, ch, dang = {u: 0 for u in pmap}, {u: [] for u in pmap}, False
    for u, ps in pmap.items():
        for p in ps:
            if p in pmap: indeg[u] += 1; ch[p].append(u)
            else: dang = True
    ready, order, anc = sorted(u for u, d in indeg.items() if d == 0), [], {}
    while ready:
        u = ready.pop(0); order.append(u); ps = [p for p in pmap[u] if p in pmap]; anc[u] = set(ps).union(*(anc[p] for p in ps))
        for v in ch[u]: indeg[v] -= 1; (ready.append(v), ready.sort()) if indeg[v] == 0 else None
    req(len(order) == len(pmap), cyc_err); return order, anc, dang
def verify_entity(raw, live_anchors=None):
    b = raw.encode() if isinstance(raw, str) else raw; req(b.endswith(b"\n") and b"\r" not in b[:-1] and b"\n" not in b[:-1], "E_ENTITY_IDENTITY_INVALID")
    obj = jcs_parse(b[:-1], True); req(isinstance(obj, dict) and b[:-1] == jcs(obj, True).encode() and obj.get("format") == "sula-bio/entity@1" and isinstance(obj.get("extensions"), dict), "E_ENTITY_IDENTITY_INVALID")
    crit = obj.get("crit"); req(isinstance(crit, list) and all(isinstance(x, str) for x in crit), "E_ENTITY_IDENTITY_INVALID"); req(not crit, "E_UNSUPPORTED_CRIT")
    eid, gen = obj.get("entity_id", ""), obj.get("genesis"); req(RE_EID2.match(eid) and isinstance(gen, dict), "E_ENTITY_IDENTITY_INVALID"); req(valid_utc(gen.get("created_at")), "E_INVALID_TIME")
    req(gen.get("kind") in KINDS and isinstance(gen.get("nonce"), str) and RE_HEX64.match(gen["nonce"]) and is_sline(gen.get("initial_name"), 128), "E_ENTITY_IDENTITY_INVALID")
    if "inception" in gen:
        inc = gen["inception"]; ks = inc.get("keys") if isinstance(inc, dict) else None
        req(isinstance(inc, dict) and isinstance(ks, list) and ks and len(set(ks)) == len(ks) and all(isinstance(k, str) and RE_FP.match(k) for k in ks) and isinstance(inc.get("next_digest"), str) and RE_DIG.match(inc["next_digest"]) and is_int(inc.get("threshold")) and 1 <= inc["threshold"] <= len(ks) and isinstance(inc.get("require_fido_for_laws", False), bool), "E_ENTITY_IDENTITY_INVALID")
    if "anchors" in gen: ga = gen["anchors"]; req(isinstance(ga, dict) and ("git_root_commits" not in ga or (isinstance(ga["git_root_commits"], list) and all(isinstance(c, str) and RE_GIT.match(c) for c in ga["git_root_commits"]))) and all(k not in ga or is_sline(ga[k], 128) for k in ("volume_uuid", "hardware_serial")), "E_ENTITY_IDENTITY_INVALID")
    if "forked_from" in gen: ff = gen["forked_from"]; req(isinstance(ff, dict) and isinstance(ff.get("entity_id"), str) and RE_EID2.match(ff["entity_id"]), "E_ENTITY_IDENTITY_INVALID"); req(valid_utc(ff.get("forked_at")), "E_INVALID_TIME"); req("why" not in ff or is_sline(ff["why"], 512), "E_ENTITY_IDENTITY_INVALID")
    req(("migrated_from" not in gen or RE_RDNS.match(str(gen["migrated_from"]))) and eid == "e2" + b32(bytes.fromhex(dhash("sula-bio/genesis@1", jcs(gen, True).encode())))[:32], "E_ENTITY_IDENTITY_INVALID")
    if live_anchors and isinstance(gen.get("anchors"), dict):
        ga, la = gen["anchors"], live_anchors; ps = [(bool(ga.get("git_root_commits") and la.get("git_root_commits")), bool(set(ga.get("git_root_commits", [])) & set(la.get("git_root_commits", []))))] + [(bool(ga.get(k) and la.get(k)), ga.get(k) == la.get(k)) for k in ("volume_uuid", "hardware_serial")]
        req(not (any(c for c, _ in ps) and not any(h for c, h in ps if c)), "E_IDENTITY_COPIED")
    return obj
def verify_sshsig(sig, payload, ns, pubkey):
    req(sig and pubkey, "E_BAD_SIGNATURE")
    with tempfile.TemporaryDirectory() as td:
        p = pathlib.Path(td); (p / "a").write_text(f"signer {pubkey}\n", "utf-8"); (p / "s").write_text(sig, "utf-8"); r = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(p / "a"), "-I", "signer", "-n", ns, "-s", str(p / "s")], input=payload.encode(), capture_output=True); req(r.returncode == 0, "E_BAD_SIGNATURE", r.stderr.decode("utf-8", "replace").strip())
def parse_honored(raw, honor_root=None):
    b = raw.encode() if isinstance(raw, str) else raw
    if honor_root is not None: req(RE_DIG.match(honor_root) and "sha256:" + dhash("sula-bio/honored-set@1", b) == honor_root, "E_KEY_ROTATION_INVALID")
    if not b: return set()
    req(b.endswith(b"\n") and b"\r" not in b, "E_KEY_ROTATION_INVALID"); ls = b[:-1].decode("utf-8").split("\n"); req(all(RE_DIG.match(x) for x in ls) and all(ls[i] > ls[i - 1] for i in range(1, len(ls))), "E_KEY_ROTATION_INVALID"); return set(ls)
def verify_entry(raw, eid=None, tombstones=None, ctrls=None, pubkeys=None, revoked=None, endorsed=None):
    req(raw.startswith("---\n") and "\n---\n\n" in raw[4:], "E_CORRUPT_ENTRY")
    hdr, body = raw[4:].split("\n---\n\n", 1); body = body.replace("\r\n", "\n").replace("\r", "\n").rstrip("\n") + "\n"; fm, prev = {}, None
    for line in hdr.split("\n"):
        req(": " in line, "E_CORRUPT_ENTRY"); k, vr = line.split(": ", 1); req(k != "" and " " not in k and "\t" not in k, "E_CORRUPT_ENTRY")
        req(is_ascii(k), "E_CANON_NONCANONICAL"); req(k not in fm, "E_CANON_DUPLICATE_KEY", k); req(prev is None or k > prev, "E_CORRUPT_ENTRY"); prev, fm[k] = k, jcs_parse(vr, env=(k != "content_meta"))
    req("sha256" not in fm, "E_CORRUPT_ENTRY"); env = {k: v for k, v in fm.items() if k not in NON_ENV}
    req(env.get("format") == "sula-bio/entry@4" and env.get("temporal_law") in ("state", "grain") and (not eid or env.get("entity_id") == eid) and isinstance(env.get("crit", []), list), "E_CORRUPT_ENTRY")
    req(not env.get("crit"), "E_UNSUPPORTED_CRIT"); lid, cd, od, seal = env.get("id", ""), env.get("content", ""), env.get("op_digest", ""), fm.get("seal", "")
    req(RE_EID2.match(env.get("entity_id", "")) and lid.startswith("k-") and RE_HEX64.match(lid[2:]) and RE_DIG.match(cd) and RE_DIG.match(od) and RE_DIG.match(seal), "E_CORRUPT_ENTRY")
    hk, e_op = lid[2:], {k: v for k, v in env.items() if k not in {"content", "op_digest", "recorded_at", "signer"}}
    req("sha256:" + dhash("sula-bio/entry@4", jcs(env, True).encode()) == seal and "sha256:" + dhash("sula-bio/op@4", hk.encode(), jcs(e_op, True).encode(), cd.encode()) == od and ("erased" not in fm or isinstance(fm["erased"], bool)), "E_CORRUPT_ENTRY")
    erased, c_obj, ent_eid = fm.get("erased") is True, None, env["entity_id"]
    if erased:
        req("salt" not in fm and "content_meta" not in fm and body == "[ERASED]\n", "E_CORRUPT_ENTRY")
        if tombstones is not None: ts = [t for t in tombstones if t.get("entity_id") == ent_eid and lid in t.get("erases", [])]; req(ts and (not ctrls or any(t.get("_ok") for t in ts)), "E_UNAUTHORIZED_PURGE")
    else: sh, cm = str(fm.get("salt", "")), fm.get("content_meta"); req(RE_HEX32.match(sh) and isinstance(cm, dict) and "body" not in cm and isinstance(cm.get("title"), str) and cm["title"] != "", "E_CORRUPT_ENTRY"); c_obj = dict(cm, body=body); req("sha256:" + dhash("sula-bio/content@4", bytes.fromhex(sh), jcs(c_obj, False).encode()) == cd, "E_CORRUPT_ENTRY")
    prov, sig, signer, gov = env.get("provenance", ""), fm.get("sig", ""), env.get("signer", ""), bool(ctrls or revoked)
    req(not (isinstance(prov, str) and prov.endswith("✓") and (not sig or not signer)) and not (sig and not signer), "E_BAD_SIGNATURE")
    if sig and (pubkeys or gov):
        pk = (pubkeys or {}).get(signer, ""); req(pk, "E_BAD_SIGNATURE"); verify_sshsig(sig, seal, "sula-bio-entry@4", pk)
        if gov and seal not in (endorsed or set()) and signer not in (ctrls or set()) and seal not in (revoked or {}).get(signer, ()) and isinstance(prov, str) and prov.endswith("✓"): env = dict(env, provenance=prov[:-1])
    elif isinstance(prov, str) and prov.endswith("✓"): env = dict(env, provenance=prov[:-1])
    return {"id": lid, "hk": hk, "c": cd[7:], "seal": seal, "env": env, "e_op": jcs(e_op, True), "c_jcs": None if c_obj is None else jcs(c_obj, False), "erased": erased}
def verify_erasure(obj, ctrls=None, pubkeys=None, eid=None):
    req(isinstance(obj, dict) and obj.get("format") == "sula-bio/erasure@1" and obj.get("reason_class") in REASONS and isinstance(obj.get("crit", []), list), "E_INVALID_REQUEST"); req(not obj.get("crit"), "E_UNSUPPORTED_CRIT")
    req(not eid or obj.get("entity_id") == eid, "E_UNAUTHORIZED_PURGE"); env, seal = {k: v for k, v in obj.items() if k not in {"seal", "sig", "note_salt", "note_obj"}}, obj.get("seal", ""); req(RE_DIG.match(seal) and "sha256:" + dhash("sula-bio/erasure@1", jcs(env, True).encode()) == seal, "E_UNAUTHORIZED_PURGE")
    if "note_obj" in obj: ns = str(obj.get("note_salt", "")); req(RE_HEX32.match(ns) and "sha256:" + dhash("sula-bio/erasure-note@1", bytes.fromhex(ns), jcs(obj["note_obj"], False).encode()) == obj.get("note", ""), "E_CORRUPT_ENTRY")
    if ctrls: req("sig" in obj and obj.get("by") in ctrls, "E_UNAUTHORIZED_PURGE"); pk = (pubkeys or {}).get(obj["by"], ""); req(pk, "E_BAD_SIGNATURE"); verify_sshsig(obj["sig"], seal, "sula-bio-erasure@1", pk)
    return dict(obj, _ok=bool(ctrls))
def fold_entries(recs):
    by_hk, warns, cont, canon = {}, set(), set(), []
    [by_hk.setdefault(r["hk"], []).append(r) for r in recs]
    for hk, grp in by_hk.items():
        live = [r for r in grp if not r["erased"]]
        if live: (canon.append(min(live, key=lambda x: x["c"])) if len({(r["e_op"], r["c_jcs"]) for r in live}) == 1 else (canon.extend(live), cont.add("k-" + hk)))
    all_ids, sup, pars = {r["id"] for r in recs}, set(), (lambda e: ([e["supersedes"]] if e.get("supersedes") else []) + list(e.get("additional_parents", [])) + list(e.get("resolves", [])))
    [warns.add("W_DANGLING_REF") for r in canon if any(p not in all_ids for p in pars(r["env"])) or any(ref.startswith("entry:") and ref[6:] not in all_ids for ref in r["env"].get("evidence_refs", []))]
    for t in canon:
        g_sup = lambda o: (o["env"].get("kind") == "correction" and o["env"].get("supersedes") == t["id"]) or (o["env"].get("kind") == "resolution" and len(o["env"].get("resolves", [])) >= 2 and t["id"] in o["env"].get("resolves", []))
        if any(o["id"] != t["id"] and (g_sup(o) if t["env"]["temporal_law"] == "grain" else (t["id"] in pars(o["env"]))) for o in canon): sup.add(t["id"])
    act = [r for r in canon if r["id"] not in sup]; act_ids, by_p, by_s = {r["id"] for r in act}, {}, {}
    for r in act:
        e = r["env"]; [cont.update([r["id"], c]) for c in e.get("conflicts_with", []) if c in act_ids]
        if e.get("supersedes"): by_p.setdefault(e["supersedes"], set()).add(r["id"])
        if e["temporal_law"] == "state" and e.get("subject_key"): by_s.setdefault(e["subject_key"], set()).add(r["id"])
    [cont.update(g) for g in list(by_p.values()) + list(by_s.values()) if len(g) >= 2]
    return {"active": sorted(act_ids), "superseded": sorted(sup), "contested": sorted(cont & act_ids), "warnings": sorted(warns)}
def verify_laws(wrappers, ctrls=None, pubkeys=None, fido=False, revoked=None, endorsed=None):
    nodes, props = {}, []
    for w in wrappers:
        ev, eh = w.get("event"), w.get("event_hash", ""); req(isinstance(ev, dict) and ev.get("format") == "sula-bio/law-event@4" and RE_DIG.match(eh) and isinstance(ev.get("crit", []), list), "E_LAWS_CORRUPT")
        req(not ev.get("crit"), "E_UNSUPPORTED_CRIT"); req("sha256:" + dhash("sula-bio/law-event@4", jcs(ev, True).encode()) == eh, "E_LAWS_CORRUPT"); op = ev.get("op")
        if op == "add": req("law_id" not in ev and isinstance(ev.get("nonce"), str) and RE_HEX32.match(ev["nonce"]) and isinstance(ev.get("text"), str) and ev["text"] != "", "E_LAWS_CORRUPT"); lid = "L-" + b32(bytes.fromhex(eh[7:]))[:10]
        else: req(op in ("edit", "retract", "resolve") and isinstance(ev.get("law_id"), str) and ev["law_id"].startswith("L-") and len(ev["law_id"]) >= 4, "E_LAWS_CORRUPT"); lid = ev["law_id"]
        enf, by = True, ev.get("by", "")
        if ctrls and eh not in (endorsed or set()):
            if "sig" not in w or (by not in ctrls and eh not in (revoked or {}).get(by, ())): enf = False
            else: pk = (pubkeys or {}).get(by, ""); req(not fido or pk.startswith("sk-ssh-ed25519@openssh.com "), "E_BAD_SIGNATURE"); req(pk, "E_BAD_SIGNATURE"); verify_sshsig(w["sig"], eh, "sula-bio-law-event@4", pk)
        nodes[eh] = {"ev": ev, "lid": lid, "parents": list(ev.get("parents", [])), "enf": enf}; (props.append(eh) if not enf else None)
    audit, anc, dang = topo_dag({u: n["parents"] for u, n in nodes.items()}, "E_LAWS_CYCLE"); by_law, laws = {}, {}
    [by_law.setdefault(n["lid"], []).append(u) for u, n in nodes.items() if n["enf"]]
    for lid, evs in by_law.items():
        fr = sorted(u for u in evs if not any(u in anc[v] for v in evs if v != u)); rev = "lr4:" + dhash("sula-bio/law-rev@4", *(x.encode() for x in fr))[:16]
        nr = [u for u in fr if not (nodes[u]["ev"]["op"] == "retract" or (nodes[u]["ev"]["op"] == "resolve" and nodes[u]["ev"].get("outcome") == "retract"))]
        laws[lid] = {"status": "retracted" if not nr else ("contested" if len(fr) >= 2 else "active"), "frontier": fr, "expect_rev": rev, "texts": [nodes[u]["ev"].get("text", "") for u in nr]}
    return {"laws": laws, "proposals": sorted(props), "audit_order": audit, "warnings": ["W_LAWS_DANGLING_PARENT"] if dang else []}
split_ndjson = lambda raw: (lambda b: [] if not b else (req(b.endswith(b"\n"), "E_SESSION_CORRUPT"), b[:-1].split(b"\n"))[1])(raw.replace(b"\r\n", b"\n") if b"\r\n" in raw else raw)
def verify_session(lines, eid, sid, tombstones=None, pubkeys=None, ctrls=None):
    h = dhash("sula-bio/session-genesis@2", eid.encode(), sid.encode())
    for idx, line in enumerate(lines, 1):
        rec = jcs_parse(line, False) if isinstance(line, (str, bytes)) else line; env = rec.get("env")
        req(isinstance(env, dict) and env.get("format") == "sula-bio/session-turn@2" and is_int(env.get("turn_seq")) and env["turn_seq"] == idx and env.get("entity_id") == eid and isinstance(env.get("crit", []), list), "E_SESSION_CORRUPT")
        req(not env.get("crit"), "E_UNSUPPORTED_CRIT"); req(env.get("turn_id") == "sk-" + dhash("sula-bio/turn-key@2", eid.encode(), env["client"].encode(), env["conversation_id"].encode(), str(env.get("turn_index", idx)).encode()), "E_SESSION_CORRUPT")
        if rec.get("erased") is True:
            req("salt" not in rec and "content_obj" not in rec, "E_SESSION_CORRUPT")
            if tombstones is not None: ts = [t for t in tombstones if t.get("entity_id") == eid and env["turn_id"] in t.get("erases", [])]; req(ts and (not ctrls or any(t.get("_ok") for t in ts)), "E_UNAUTHORIZED_PURGE")
        else: sh, co = str(rec.get("salt", "")), rec.get("content_obj"); req(RE_HEX32.match(sh) and isinstance(co, dict) and "content_parts" in co and "attrib_evidence" in co and "sha256:" + dhash("sula-bio/turn-content@2", bytes.fromhex(sh), jcs(co, False).encode()) == env.get("content"), "E_SESSION_CORRUPT")
        h = dhash("sula-bio/session-turn@2", ("sha256:" + h).encode(), jcs(env, True).encode()); req(rec.get("chain_hash") == "sha256:" + h, "E_SESSION_CORRUPT")
        if "sig" in rec and pubkeys: verify_sshsig(rec["sig"], rec["chain_hash"], "sula-bio-session@2", pubkeys.get(env.get("signer", "")))
    return {"head": "sha256:" + h, "turns": len(lines)}
def _unc_host(h):
    if not h or h in (".", "?", "..") or len(h) > 253: return False
    if h.startswith("[") and h.endswith("]"):
        try: return isinstance(ipaddress.ip_address(h[1:-1]), ipaddress.IPv6Address)
        except ValueError: return False
    return not any(c in h for c in ':/\\?*% <>"|') and all(re.match(r"\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z", l) for l in h.split("."))
def verify_path(inp):
    op = inp["op"]
    if op == "file_uri":
        raw = inp["uri"].strip(); req(not _ctl(raw), "E_INVALID_URI"); u = urllib.parse.urlparse(raw); p = urllib.parse.unquote(u.path); req(u.scheme.lower() == "file" and not u.query and not u.fragment and "@" not in u.netloc and not _ctl(p) and (not u.netloc or not _ctl(u.netloc)), "E_INVALID_URI")
        if inp.get("os") == "windows": return ("\\\\" + u.netloc + p.replace("/", "\\") if (req(_unc_host(u.netloc) and p.startswith("/") and len(p) >= 2, "E_INVALID_URI") or True) else "") if u.netloc and u.netloc.lower() != "localhost" else (req(re.match(r"^/[A-Za-z]:/", p), "E_INVALID_URI"), p[1:].replace("/", "\\"))[1]
        req((not u.netloc or u.netloc.lower() == "localhost") and p.startswith("/"), "E_INVALID_URI"); return p
    if op == "rel_anchor":
        raw = inp["path"]; req(not _ctl(raw) and not raw.startswith(("/", "\\")) and not re.match(r"^[A-Za-z]:", raw) and not (inp.get("mode") == "canonical" and "\\" in raw), "E_FS_UNSAFE"); parts = [x for x in raw.replace("\\", "/").split("/") if x not in ("", ".")]
        req(parts and ".." not in parts and all(":" not in s and not s.endswith((".", " ")) and s.split(".", 1)[0].rstrip(" ").upper() not in DOS_RES for s in parts), "E_FS_UNSAFE"); return "/".join(parts)
    if op == "fs_safety": req(not (inp.get("is_symlink") or inp.get("nlink", 1) > 1 or inp.get("escapes_root")), "E_FS_UNSAFE"); return "ok"
    if op == "racy_clean": return "reverify" if inp["mtime"] >= inp["cache_built_at"] - inp.get("window_sec", 3) else "cached"
    if op == "posix_perms": return (req(inp.get("mode") != "system", "E_FS_NO_POSIX_PERMS"), {"writable": True, "warning": "W_FS_NO_POSIX_PERMS"})[1] if inp["perm_class"] == "unsupported" else {"writable": True, "warning": ""}
    raise BioErr("E_INVALID_REQUEST", op)
def verify_trust(inp):
    op = inp["op"]
    if op == "sshsig": verify_sshsig(inp["sig"], inp["payload"], inp["namespace"], inp["pubkey"]); return "ok"
    if op == "rotate": req(is_int(inp.get("threshold")) and inp["threshold"] >= 1 and len(set(inp.get("valid_signers", [])) & set(inp["active_keys"])) >= inp["threshold"] and "sha256:" + dhash("sula-bio/next-keys@1", jcs(inp["new_keys_obj"], True).encode()) == inp["prev_next_digest"], "E_KEY_ROTATION_INVALID"); return "ok"
    if op == "revoke": return "verified" if inp["target_seal"] in parse_honored(inp["honored_txt"], inp["honor_root"]) or inp.get("endorsed") else "downgraded"
    if op == "trust_item": got = "sha256:" + dhash("sula-bio/trust-item@1", inp["kind"].encode(), inp["raw"].encode()); req(got == inp["approved_hash"], "E_TRUST_UNAPPROVED"); return got
    if op == "fido_gate": req(not inp.get("require_fido") or inp["pubkey"].startswith("sk-ssh-ed25519@openssh.com "), "E_BAD_SIGNATURE"); return "ok"
    raise BioErr("E_INVALID_REQUEST", op)
def _lstat(p):
    try: return os.lstat(p)
    except OSError: return None
_small = lambda p, lim=8192: (p.read_bytes() if (st := _lstat(p)) and stat.S_ISREG(st.st_mode) and st.st_size <= lim else None)
_isdir, _ctl, _norm = (lambda p: (st := _lstat(p)) is not None and stat.S_ISDIR(st.st_mode)), (lambda s: (not s) or any(ord(c) < 0x20 or ord(c) == 0x7F for c in s)), (lambda b, t: pathlib.Path(os.path.normpath(t if os.path.isabs(t) else os.path.join(str(b), t))))
def resolve_git_common(start):
    cur = pathlib.Path(os.path.abspath(start)); st0 = _lstat(cur)
    if not st0: return None
    for _ in range(256):
        if (st := _lstat(cur)) is None or st.st_dev != st0.st_dev: break
        dg = cur / ".git"
        if _isdir(dg): return dg.resolve()
        if (raw := _small(dg)):
            ln = raw.decode("utf-8", "surrogateescape").split("\n", 1)[0].rstrip("\r").strip()
            gr = _norm(cur, t) if ln.startswith("gitdir:") and not _ctl(t := ln[7:].strip()) else None
            if gr and _isdir(gr) and _small(gr / "HEAD", 4096) is not None:
                gd, wp = gr.resolve(), gr.parent
                if _isdir(wp) and wp.name == "worktrees":
                    ct = cr.decode("utf-8", "surrogateescape").strip(" \t\r\n") if (cr := _small(gd / "commondir")) else ""; cp = None if _ctl(ct) else _norm(gr, ct); bf = gd / "gitdir"
                    if cp and _isdir(cp) and cp.resolve() == wp.parent.resolve() and _small(cp.resolve() / "HEAD", 4096) is not None and (_lstat(bf) is None or ((br := _small(bf)) is not None and not _ctl(bt := br.decode("utf-8", "surrogateescape").strip(" \t\r\n")) and _norm(gr, bt).resolve() == dg.resolve())): return cp.resolve()
                elif _lstat(gd / "commondir") is None and (idx := gd.as_posix().find("/.git/modules/")) > 0 and (cur.resolve() == (sr := pathlib.Path(gd.as_posix()[:idx]).resolve()) or sr in cur.resolve().parents): return gd
        if cur.parent == cur: break
        cur = cur.parent
    return None
def eval_controllers(root, ent, proot):
    eid, inc = ent["entity_id"], ent["genesis"].get("inception")
    en, act, thr, nd, fido = (True, list(inc["keys"]), inc["threshold"], inc["next_digest"], bool(inc.get("require_fido_for_laws"))) if inc else (False, [], 0, "", False)
    pks = jcs_parse((root / "controllers" / "pubkeys.json").read_bytes(), False) if (root / "controllers" / "pubkeys.json").exists() else {}; req(isinstance(pks, dict), "E_KEY_ROTATION_INVALID")
    revoked, endorsed, cdir, nodes = {}, set(), root / "controllers" / "events", {}
    if not cdir.exists(): return (set(act) or None), pks, fido, revoked, endorsed
    for p in sorted(cdir.glob("*/*.json")):
        raw = p.read_bytes(); w = jcs_parse(raw, True); ev, eh = w.get("event"), w.get("event_hash", "")
        req(isinstance(ev, dict) and ev.get("format") == "sula-bio/controller-event@1" and ev.get("entity_id") == eid and RE_DIG.match(eh) and isinstance(ev.get("crit", []), list), "E_KEY_ROTATION_INVALID")
        req(not ev.get("crit"), "E_UNSUPPORTED_CRIT"); req("sha256:" + dhash("sula-bio/controller-event@1", jcs(ev, True).encode()) == eh and p.parent.name == eh[7:9] and p.name == eh[7:] + ".json" and eh not in nodes, "E_KEY_ROTATION_INVALID")
        if isinstance(ev.get("pubkeys"), dict): pks.update({k: v for k, v in ev["pubkeys"].items() if isinstance(v, str)})
        nodes[eh] = (w, raw, list(ev.get("parents", [])))
    order, anc, _ = topo_dag({u: v[2] for u, v in nodes.items()}, "E_KEY_ROTATION_INVALID")
    [req(u in anc[v] or v in anc[u], "E_KEY_ROTATION_INVALID") for i, u in enumerate(order) for v in order[i + 1:] if nodes[u][0]["event"].get("op") in ("bootstrap", "rotate", "revoke") or nodes[v][0]["event"].get("op") in ("bootstrap", "rotate", "revoke")]
    home, mac = pathlib.Path.home(), sys.platform == "darwin"
    tpaths = ([proot / "trust.json"] if proot and proot.resolve() != (root / "private").resolve() else []) + [pathlib.Path(os.environ[k]) / s for k, s in (("SULA_BIO_DATA", f"trust/{eid}.json"), ("XDG_DATA_HOME", f"sula-bio/trust/{eid}.json"), ("SULA_BIO_CONFIG", "trust.json"), ("XDG_CONFIG_HOME", "sula-bio/trust.json")) if os.environ.get(k)] + [home / ("Library/Application Support/sula-bio/data" if mac else ".local/share/sula-bio") / f"trust/{eid}.json", home / ("Library/Application Support/sula-bio" if mac else ".config/sula-bio") / "trust.json"]
    tok = lambda raw: any(tp.is_file() and tp.stat().st_size < 1 << 20 and any(it.get("kind") == "controller_bootstrap" and it.get("digest") == "sha256:" + dhash("sula-bio/trust-item@1", b"controller_bootstrap", raw) for it in json.loads(tp.read_text("utf-8")).get("items", [])) for tp in tpaths)
    vsigs = lambda w, eh, al: [fp for fp, arm in dict(w.get("sigs") or {}, **({w["event"]["by"]: w["sig"]} if w.get("sig") and w["event"].get("by") else {})).items() if fp in al and (req(pk := pks.get(fp, ""), "E_BAD_SIGNATURE"), verify_sshsig(arm, eh, "sula-bio-controller@1", pk))]
    for eh in order:
        w, raw, _ = nodes[eh]; ev, op = w["event"], w["event"].get("op")
        if op in ("bootstrap", "rotate"):
            ks, t, n = ev.get("keys", []), ev.get("threshold", 0), ev.get("next_digest", "")
            if op == "bootstrap":
                req(not en, "E_KEY_ROTATION_INVALID")
                if not (tok(jcs(ev, True).encode()) or tok(raw)): return None, pks, False, {}, set()
            else: req(en and len(vsigs(w, eh, set(act))) >= thr and "sha256:" + dhash("sula-bio/next-keys@1", jcs({"keys": ks, "threshold": t}, True).encode()) == nd, "E_KEY_ROTATION_INVALID")
            req(ks and len(set(ks)) == len(ks) and all(RE_FP.match(k) for k in ks) and is_int(t) and 1 <= t <= len(ks) and RE_DIG.match(n), "E_KEY_ROTATION_INVALID"); en, act, thr, nd, fido = True, list(ks), t, n, bool(ev.get("require_fido_for_laws", fido if op == "rotate" else False))
        elif op == "revoke":
            tk, hr, hc, rc = ev.get("key", ""), ev.get("honor_root", ""), ev.get("honor_count", -1), ev.get("reason_class", ""); rem = [k for k in act if k != tk]
            req(en and tk in act and len(rem) >= thr and rc in ("departure", "compromise", "rotation") and is_int(hc) and hc >= 0 and len(vsigs(w, eh, set(rem))) >= thr, "E_KEY_ROTATION_INVALID")
            hf = root / "controllers" / "honored" / (fp_slug(tk) + ".txt"); req(hf.is_file(), "E_KEY_ROTATION_INVALID"); hset = parse_honored(hf.read_bytes(), hr); req(len(hset) == hc, "E_KEY_ROTATION_INVALID"); act, revoked[tk] = rem, hset
        elif op == "endorse": ts = ev.get("target_seal", ""); req(en and RE_DIG.match(ts), "E_KEY_ROTATION_INVALID"); req(len(vsigs(w, eh, set(act))) >= thr, "E_BAD_SIGNATURE"); endorsed.add(ts)
        else: raise BioErr("E_KEY_ROTATION_INVALID", str(op))
    return (set(act) if en else None), pks, fido, revoked, endorsed
def verify_ledger(ledger_dir, private_root=None):
    root = pathlib.Path(ledger_dir); check_format((root / "FORMAT").read_bytes() if (root / "FORMAT").exists() else None); ent = verify_entity((root / "bio.json").read_bytes()); eid = ent["entity_id"]
    proot = pathlib.Path(private_root) if private_root else (root / "private" if _isdir(root / "private") else ((gcd / "sula-bio" / "e" / eid) if (gcd := resolve_git_common(root.parent if root.name == ".sula-bio" else root)) else None))
    ctrls, pks, fido, revoked, endorsed = eval_controllers(root, ent, proot)
    ts = [(req(p.parent.name == t["seal"][7:9] and p.name in (f"e-{t['seal'][7:]}.json", f"{t['seal'][7:39]}.json"), "E_UNAUTHORIZED_PURGE"), t)[1] for d in ([root / "erasures"] + ([proot / "erasures"] if proot else [])) if d.exists() for p in sorted(d.glob("*/*.json")) for t in [verify_erasure(jcs_parse(p.read_bytes(), False), ctrls, pks, eid)]]
    recs = [(req(p.parent.name == r["hk"][:2] and p.name == f"k-{r['hk']}.{r['c'][:12]}.md", "E_CORRUPT_ENTRY"), r)[1] for p in (sorted((root / "entries").glob("*/*.md")) if (root / "entries").exists() else []) for r in [verify_entry(p.read_bytes().decode("utf-8"), eid, ts, ctrls, pks, revoked, endorsed)]]
    lws = [(req(RE_DIG.match(w.get("event_hash", "")) and p.parent.name == w["event_hash"][7:9] and p.name == w["event_hash"][7:] + ".json", "E_LAWS_CORRUPT"), w)[1] for p in (sorted((root / "laws" / "events").glob("*/*.json")) if (root / "laws" / "events").exists() else []) for w in [jcs_parse(p.read_bytes(), True)]]
    sdir = (proot / "sessions") if (proot and (proot / "sessions").exists()) else (root / "sessions"); sn = sum(verify_session(split_ndjson(p.read_bytes()), eid, p.stem, ts, pks, ctrls)["turns"] for p in sorted(sdir.rglob("*.jsonl"))) if sdir.exists() else 0
    f, l = fold_entries(recs), verify_laws(lws, ctrls, pks, fido, revoked, endorsed) if lws else {"laws": {}}
    return {"entity_id": eid, "entries": len(recs), "active": len(f["active"]), "contested": len(f["contested"]), "laws": len(l["laws"]), "session_turns": sn}
def run_vector(v):
    cat, inp, exp = v["category"], v["input"], v["expect"]
    try:
        if cat == "format": res = check_format(inp.get("raw"), inp.get("supported_read", 1), inp.get("supported_write", 1), inp.get("write", False))
        elif cat == "jcs": res = {"hex": frame(*(bytes.fromhex(x) for x in inp["parts_hex"])).hex()} if inp.get("op") == "frame_tuple" else (lambda raw, env: (lambda c: (req(not inp.get("verify_canonical") or raw == c.encode(), "E_CANON_NONCANONICAL"), {"canonical": c})[1])(jcs(jcs_parse(raw, env), env)))(bytes.fromhex(inp["raw_hex"]) if "raw_hex" in inp else inp["raw"].encode(), inp.get("envelope", True))
        elif cat == "entity": obj = verify_entity(bytes.fromhex(inp["raw_hex"]) if "raw_hex" in inp else inp["raw"].encode(), inp.get("live_anchors")); res = {"entity_id": obj["entity_id"], "extra_keys": sorted(k for k in obj if k not in {"crit", "entity_id", "extensions", "format", "genesis"})}
        elif cat == "unicode": res = {"nfc": unicodedata.normalize("NFC", inp["text"])} if inp.get("op") == "nfc" else (lambda e, t: {"escaped": e, "normalized": t, "warning": "W_INVISIBLE_UNICODE" if t else ""})(*scan_unicode(inp["text"]))
        elif cat in ("entry", "grease", "purge"):
            op, ctrls, pks = inp.get("op", "entry"), set(inp["controllers"]) if inp.get("controllers") else None, inp.get("pubkeys")
            if op == "erasure": verify_erasure(inp["tombstone"], ctrls, pks, inp.get("eid")); res = {"ok": True}
            elif op == "replay": hk, od = dhash("sula-bio/idem-key@4", inp["eid"].encode(), inp["ns"].encode(), inp["K"].encode()), inp.get("on_disk"); res = {"state": "first_write", "hk": hk} if not od else ((req(False, "E_ERASED")) if od.get("erased") else (req("sha256:" + dhash("sula-bio/op@4", hk.encode(), jcs(inp["E_op"], True).encode(), ("sha256:" + dhash("sula-bio/content@4", bytes.fromhex(od["salt"]), jcs(inp["C"], False).encode())).encode()) == od["op_digest"], "E_IDEMPOTENCY_CONFLICT"), {"state": "replay_hit", "hk": hk})[1])
            elif op == "fold": res = fold_entries([verify_entry(m, inp.get("eid"), inp.get("tombstones")) for m in inp["entries"]])
            elif op == "session_purge": res = verify_session(inp["lines"], inp["eid"], inp["sid"], [verify_erasure(t, ctrls, pks, inp.get("eid")) for t in inp.get("tombstones", [])], pks, ctrls)
            else: ts = [verify_erasure(t, ctrls, pks, inp.get("eid")) for t in inp.get("tombstones", [])] if "tombstones" in inp else None; r = verify_entry(inp["raw"], inp.get("eid"), ts, ctrls, pks); res = {"id": r["id"], "seal": r["seal"], "erased": r["erased"]}
        elif cat == "laws-merge":
            if inp.get("op") == "cas_check": lr = verify_laws(inp["events"])["laws"][inp["law_id"]]; req(len(lr["frontier"]) < 2, "E_LAWS_CONTESTED"); req(lr["expect_rev"] == inp["expect_rev"], "E_EXPECT_REV"); res = {"ok": True, "expect_rev": lr["expect_rev"]}
            else: res = verify_laws(inp["events"], set(inp["controllers"]) if inp.get("controllers") else None, inp.get("pubkeys"), inp.get("require_fido", False))
        elif cat == "sessions": res = verify_session(split_ndjson(inp["raw_ndjson"].encode("utf-8")) if "raw_ndjson" in inp else inp["lines"], inp["eid"], inp["sid"], inp.get("tombstones"), inp.get("pubkeys"))
        elif cat in ("trust", "paths"): res = {"result": (verify_trust if cat == "trust" else verify_path)(inp)}
        else: raise BioErr("E_INVALID_REQUEST", cat)
        return (False, f"expected {exp['error']}, got {res}") if "error" in exp else next(((False, f"{k}: got {res.get(k)!r}, want {w!r}") for k, w in exp.items() if res.get(k) != w), (True, ""))
    except BioErr as e: return (True, "") if exp.get("error") == e.code else (False, f"got {e.code} ({e}), want {exp.get('error', 'ok')}")
def main():
    a = sys.argv[1:]
    if len(a) == 2 and a[0] == "--vectors":
        vs = [v for p in sorted(pathlib.Path(a[1]).glob("*/*.json")) for v in json.loads(p.read_text("utf-8"))]; fail = [f"{v['id']}: {m}" for v in vs for ok, m in [run_vector(v)] if not ok]
        print(f"sbverify: {len(vs) - len(fail)}/{len(vs)} vectors passed"); (([print("FAIL:", f, file=sys.stderr) for f in fail[:20]], sys.exit(1)) if fail else None); return
    pairs = list(zip(a[0::2], a[1::2])) if len(a) % 2 == 0 else []; opts = dict(pairs) if pairs and all(k in ("--ledger", "--private-root") for k, _ in pairs) and len(dict(pairs)) == len(pairs) else {}
    print(json.dumps(verify_ledger(opts["--ledger"], opts.get("--private-root")), sort_keys=True)) if "--ledger" in opts else (print("usage: sbverify.py --vectors <dir> | --ledger <dir> [--private-root <dir>]", file=sys.stderr), sys.exit(2))
if __name__ == "__main__": main()
