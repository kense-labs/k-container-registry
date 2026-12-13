namespace container_registry;
import os;
import .internal.registry_yaml;
import .internal.registry_val;
import .internal.registry_ip;
import std;
import net;
import .internal.registry_http;
import .internal.registry_hash;
fn registry_diagnostic(rc: i64) -> const u8[:] {
    if rc == 0 { return "ok"; } if rc == 1 { return "invalid request"; }
    if rc == 2 { return "HTTP exchange failed"; } if rc == 3 { return "unexpected blob size"; } if rc == 4 { return "digest mismatch"; } if rc == 5 { return "read timed out"; } return "registry refused request";
}
fn valid_digest(d: const u8[:]) -> bool {
    if d.len != 71 || !starts_with(d, "sha256:") { return false; }
    for b in d[7..] { if !(b >= 48 && b <= 57) && !(b >= 97 && b <= 102) { return false; } }
    return true;
}
fn valid_repo(repo: const u8[:]) -> bool {
    if repo.len == 0 || repo.len > 255 || repo[0] == 47 || repo[repo.len - 1] == 47 { return false; }
    for part in split(repo, '/') {
        var sep = 0;
        if part.len == 0 { return false; }
        for j in part.len {
            let b = part[j]; if (b >= 97 && b <= 122) || (b >= 48 && b <= 57) { sep = 0; continue; }
            if j == 0 { return false; }
            if b == 45 && (sep == 0 || sep == 1) { sep = 1; }
            else if b == 95 && (sep == 0 || sep == 2) { sep = if sep == 0 { 2 } else { 3 }; }
            else if b == 46 && sep == 0 { sep = 4; } else { return false; }
        }
        if sep != 0 { return false; }
    }
    return true;
}
fn verify_blob(data: const u8[:], digest: const u8[:], size: i64, out: u8[>..]&) -> i64 {
    if !valid_digest(digest) || size < 0 || size > 67108864 { return 1; }
    if data.len != size { return 3; }
    let hash = registry_hash::sha256_hex(data);
    if hash[..] != digest[7..] { return 4; }
    out.append(data); return 0;
}
// Takes ownership of a fresh connected descriptor, including on validation failure.
fn get_blob(fd: i64, host: const u8[:], repo: const u8[:], digest: const u8[:], size: i64, ms: i64, out: u8[>..]&) -> i64 {
    if fd <= 0 { return 1; }
    if !valid_repo(repo) || !valid_digest(digest) || size < 0 || size > 67108864 || ms < 1 || ms > 60000 || host.len == 0 || host.len > 260 { net::close(fd); return 1; }
    for c in host { if !((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c == 45 || c == 46 || c == 58 || c == 91 || c == 93) { net::close(fd); return 1; } }
    let path = str("/v2/", repo, "/blobs/", digest);
    var body = str(""); let status = registry_http::send(fd, host, path, size, ms as i32, digest, body);
    if status == -4 { return 4; } if status == -3 { return 5; } if status == -2 { return 3; } if status < 0 { return 2; }
    if status != 200 { return status; }
    return verify_blob(body, digest, size, out);
}
fn alpha(c: u8) -> bool { return (c >= 97 && c <= 122) || (c >= 48 && c <= 57); }
fn word(c: u8) -> bool { return alpha(c) || (c >= 65 && c <= 90); }
fn registry(s: const u8[:]) -> bool {
    if s.len == 0 { return false; } var p = 0;
    if s[0] == 91 {
        while p < s.len && s[p] != 93 { p += 1; }
        var ip: u8[16] = [0; 16];
        if p == s.len || registry_ip::parse(s[1..p], ip) != 16 { return false; } p += 1;
    } else {
        while p < s.len && s[p] != 58 { p += 1; }
        if p == 0 || p > 253 || s[p - 1] == 46 { return false; }
        for label in split(s[0..p], '.') {
            if label.len == 0 || label.len > 63 || !word(label[0]) || !word(label[label.len - 1]) { return false; }
            for c in label { if !word(c) && c != 45 { return false; } }
        }
    }
    if p == s.len { return true; }
    if s[p] != 58 || p + 1 == s.len || s.len - p > 6 { return false; }
    var port = 0; for c in s[p + 1..] { if c < 48 || c > 57 { return false; } port = port * 10 + c - 48; }
    return port > 0 && port <= 65535;
}

struct Endpoint {
    registry_name: u8[..260] = "", authority: u8[..260] = "", url: u8[..1050] = "",
    override_path: bool      = false, embedded: bool = false,
}
struct Trust {
    host: u8[..260], ca: u8[..1024] = "", cert: u8[..1024] = "", key: u8[..1024] = "",
}
struct Rewrite { pattern: u8[..512], replacement: u8[..512] }

fn local_port(host: const u8[:]) -> bool {
    var end = host.len;
    while end > 0 && host[end - 1] != ':' { end -= 1; }
    if end == 0 || host[end..] == "443" || ends_with(host, "]") { return false; }
    let name = host[..end - 1]; if name == "localhost" { return true; }
    var ip: u8[16] = [0; 16];
    if starts_with(name, "[") && ends_with(name, "]") {
        if registry_ip::parse(name[1..name.len - 1], ip) != 16 { return false; }
        for i in 15 { if ip[i] != 0 { return false; } }
        return ip[15] == 1;
    }
    return registry_ip::parse(name, ip) == 4 && ip[0] == 127;
}
fn endpoint(input: const u8[:], embedded: const u8[:], out: Endpoint&) -> bool {
    if input.len == 0 || input.len > 1024 { return false; }
    let scheme, rest, explicit = split_once(input, "://");
    if explicit && scheme != "https" && scheme != "http" { return false; }
    let address = if explicit { rest } else { input };
    let host, path, slash = split_once(address, '/');
    if host.len > 260 || !registry(host) { return false; }
    if path.len > 0 {
        if path[0] == '/' { return false; }
        for segment in split(path, '/') {
            if segment == "." || segment == ".." { return false; }
            for c in segment { if !word(c) && c != '-' && c != '.' && c != '_' && c != '~' { return false; } }
        }
    }
    let internal = host == embedded;
    let proto = if explicit { scheme } else if !internal && local_port(host) { "http" } else { "https" };
    let authority = if host == "docker.io" { "registry-1.docker.io" } else { host };
    let name = if authority == "registry-1.docker.io" { "docker.io" } else { host };
    let custom = slash && path.len > 0 && path != "v2";
    let url = str(proto, "://", authority, "/", if custom { path } else { "v2" });
    out = Endpoint { name, authority, url, custom, internal }; return true;
}
fn quoted(text: const u8[:], buf: u8[>..]&) -> bool {
    buf.push(34);
    for c in text {
        if c < 32 || c > 126 { return false; }
        if c == 34 || c == 92 { buf.push(92); }
        buf.push(c);
    }
    buf.push(34); return true;
}
fn tls_index(trust: const Trust[:], ep: const Endpoint&) -> i64 {
    var found = -1;
    for i in trust.len {
        if trust[i].host[..] == ep.authority[..] { return i; }
        if trust[i].host[..] == ep.registry_name[..] { found = i; }
    }
    return found;
}
fn tls_fields(trust: const Trust[:], ep: const Endpoint&, data: u8[>..]&) -> bool {
    let pos = tls_index(trust, ep); if pos < 0 { return true; }
    let t = trust[pos];
    if ep.url.len > 0 && !starts_with(ep.url, "https://") { return false; }
    if t.ca.len > 0 {
        data.append("ca = ["); if !quoted(t.ca, data) { return false; } data.append("]\n");
    }
    if t.cert.len > 0 {
        data.append("client = [["); if !quoted(t.cert, data) { return false; }
        data.append(", "); if !quoted(t.key, data) { return false; } data.append("]]\n");
    }
    return true;
}
fn managed_header() -> const u8[:] { return "# File generated by k3s. DO NOT EDIT.\n"; }
fn render_hosts(origin: const u8[:], mirrors: const u8[:][:], trust: const Trust[:], rules: const Rewrite[:], embedded: const u8[:], no_default: bool, out: u8[>..]&) -> bool {
    if (origin != "*" && !registry(origin)) || origin.len > 260 || mirrors.len > 64 || trust.len > 128 || rules.len > 64 || (embedded.len > 0 && !registry(embedded)) { return false; }
    for i in trust.len {
        let t = trust[i];
        if t.host[..] != "*" && !registry(t.host) { return false; }
        if (t.cert.len == 0) != (t.key.len == 0) || (t.ca.len == 0 && t.cert.len == 0) { return false; }
        for p in [t.ca[..], t.cert[..], t.key[..]] {
            if p.len > 0 && !starts_with(p, "/") { return false; }
            for c in p { if c < 32 || c > 126 { return false; } }
        }
        for j in i { if t.host[..] == trust[j].host[..] { return false; } }
    }
    for i in rules.len {
        if rules[i].pattern.len == 0 { return false; }
        for j in i { if rules[i].pattern[..] == rules[j].pattern[..] { return false; } }
    }
    var server = Endpoint { registry_name: "*", authority: "*", .. };
    if origin != "*" && !endpoint(origin, embedded, server) { return false; }
    if starts_with(server.url, "http://") && tls_index(trust, server) >= 0 {
        if !endpoint(str("https://", origin), embedded, server) { return false; }
    }
    var data = str(managed_header());
    if !no_default {
        data.append(str("server = \"", server.url[..], "\"\ncapabilities = [\"pull\", \"resolve\", \"push\"]\n"));
        if !tls_fields(trust, server, data) { return false; }
    }
    data.append("[host]\n");
    var selected: Endpoint[>..] = [];
    for i in mirrors.len {
        var ep = Endpoint { .. }; if !endpoint(mirrors[i], embedded, ep) { return false; }
        var duplicate = false;
        for prev in selected { if prev.url[..] == ep.url[..] { duplicate = true; break; } }
        if duplicate || (!no_default && i + 1 == mirrors.len && server.url[..] == ep.url[..]) { continue; }
        selected.push(ep);
        data.append(str("[host.\"", ep.url[..], "\"]\ncapabilities = [\"pull\", \"resolve\"]\n"));
        if ep.override_path { data.append("override_path = true\n"); }
        if !tls_fields(trust, ep, data) { return false; }
        if !ep.embedded && rules.len > 0 {
            data.append(str("[host.\"", ep.url[..], "\".rewrite]\n"));
            for rule in rules {
                if !quoted(rule.pattern, data) { return false; }
                data.append(" = "); if !quoted(rule.replacement, data) { return false; }
                data.push(10);
            }
        }
        if data.len > 1048576 { return false; }
    }
    if no_default && selected.len == 0 { return false; }
    out.clear(); out.append(data); return true;
}
// The caller owns the root directory. Only replace files marked as generated.
fn install_hosts(root: const u8[:], origin: const u8[:], mirrors: const u8[:][:], trust: const Trust[:], rules: const Rewrite[:], embedded: const u8[:], no_default: bool) -> i64 {
    if root.len == 0 || root.len > 1024 || contains(root, 0) || stat_kind(root, false) != 2 { return 1; }
    var data = str(""); if !render_hosts(origin, mirrors, trust, rules, embedded, no_default, data) { return 1; }
    return save_hosts(root, origin, data);
}
fn save_hosts(root: const u8[:], origin: const u8[:], data: const u8[:], check_only: bool = false) -> i64 {
    if (origin != "*" && !registry(origin)) || !starts_with(data, managed_header()) || stat_kind(root, false) != 2 { return 1; }
    let dir = str(root, "/", if origin == "*" { "_default" } else { origin });
    if check_only && stat_kind(dir, false) == 0 { return 0; }
    if stat_kind(dir, false) == 0 && !make_dir(dir) { return 2; }
    if stat_kind(dir, false) != 2 { return 2; }
    let file = str(dir, "/hosts.toml"); let kind = stat_kind(file, false);
    if kind != 0 {
        var old = str("");
        if kind != 1 || stat_size(file, false) > 1048576 || !read_file(file, old) || !starts_with(old, managed_header()) { return 3; }
        if old == data { return 0; }
    }
    if check_only { return 0; }
    return if write_file_atomic(file, data) { 0 } else { 2 };
}
fn keys_only(p: const registry_val::Pool&, id: i64, allowed: const u8[:][:]) -> bool {
    if id < 0 || p.vals[id].kind != registry_val::KIND_OBJ { return false; }
    var cur = p.vals[id].first;
    while cur >= 0 {
        let key = registry_val::sget(p, p.entries[cur].key);
        var found = false; for name in allowed { if name == key { found = true; } }
        if !found { return false; }
        cur = p.entries[cur].next;
    }
    return true;
}
fn trust_yaml(p: const registry_val::Pool&, id: i64, trust: Trust[>..]&) -> bool {
    if id < 0 { return true; }
    if p.vals[id].kind != registry_val::KIND_OBJ || p.vals[id].count > 128 { return false; }
    var cur = p.vals[id].first;
    while cur >= 0 {
        let entry = p.entries[cur]; cur = entry.next;
        let host = registry_val::sget(p, entry.key);
        if host.len > 260 || !keys_only(p, entry.val, ["tls"]) { return false; }
        let tls = registry_val::obj_get(p, entry.val, "tls");
        if !keys_only(p, tls, ["ca_file", "cert_file", "key_file", "insecure_skip_verify"]) { return false; }
        let skip = registry_val::obj_get(p, tls, "insecure_skip_verify");
        if skip >= 0 && (p.vals[skip].kind != registry_val::KIND_BOOL || p.vals[skip].bval) { return false; }
        for field in ["ca_file", "cert_file", "key_file"] {
            let slot = registry_val::obj_get(p, tls, field);
            if slot >= 0 && (p.vals[slot].kind != registry_val::KIND_STR || registry_val::as_str(p, slot).len > 1024) { return false; }
        }
        let ca = registry_val::obj_get_str(p, tls, "ca_file");
        let cert = registry_val::obj_get_str(p, tls, "cert_file");
        let key = registry_val::obj_get_str(p, tls, "key_file");
        trust.push(Trust { host, ca, cert, key });
    }
    return true;
}
fn mirror_yaml(p: const registry_val::Pool&, host: const u8[:], id: i64, trust: const Trust[:], embedded: const u8[:], no_default: bool, out: u8[>..]&) -> bool {
    if !keys_only(p, id, ["endpoint", "rewrite"]) { return false; }
    let group = registry_val::obj_get(p, id, "endpoint"); let count = registry_val::arr_len(p, group);
    if count <= 0 || count > 64 { return false; }
    var endpoints: const u8[:][64] = [""; 64];
    for i in count {
        let value = registry_val::as_str(p, registry_val::arr_get(p, group, i));
        if value.len == 0 { return false; }
        endpoints[i] = value;
    }
    var rules: Rewrite[>..] = [];
    let r = registry_val::obj_get(p, id, "rewrite");
    if r >= 0 {
        if p.vals[r].kind != registry_val::KIND_OBJ || p.vals[r].count > 64 { return false; }
        var cur = p.vals[r].first;
        while cur >= 0 {
            let e = p.entries[cur]; cur = e.next;
            let pattern = registry_val::sget(p, e.key); let replacement = registry_val::as_str(p, e.val);
            if pattern.len > 512 || replacement.len > 512 || p.vals[e.val].kind != registry_val::KIND_STR { return false; }
            rules.push(Rewrite { pattern, replacement });
        }
    }
    return render_hosts(host, endpoints[..count], trust, rules, embedded, no_default, out);
}
fn hosts_yaml(text: const u8[:], origin: const u8[:], embedded: const u8[:], no_default: bool, out: u8[>..]&) -> bool {
    if text.len == 0 || text.len > 1048576 || contains(text, 0) || (origin != "*" && !registry(origin)) { return false; }
    var p = registry_val::Pool { .. };
    let doc, err = registry_yaml::parse(p, text);
    if err.len != 0 || !keys_only(p, doc, ["mirrors", "configs"]) { return false; }
    var trust: Trust[>..] = [];
    let configs = registry_val::obj_get(p, doc, "configs");
    if !trust_yaml(p, configs, trust) { return false; }
    let group = registry_val::obj_get(p, doc, "mirrors");
    if group >= 0 && (p.vals[group].kind != registry_val::KIND_OBJ || p.vals[group].count > 128) { return false; }
    let id = registry_val::obj_get(p, group, origin);
    if id >= 0 { return mirror_yaml(p, origin, id, trust, embedded, no_default, out); }
    if registry_val::obj_get(p, configs, origin) < 0 { return false; }
    return render_hosts(origin, [], trust, [], embedded, false, out);
}
fn install_yaml(root: const u8[:], text: const u8[:], origin: const u8[:], embedded: const u8[:], no_default: bool) -> i64 {
    var data = str("");
    if root.len == 0 || root.len > 1024 || contains(root, 0) || !hosts_yaml(text, origin, embedded, no_default, data) { return 1; }
    return save_hosts(root, origin, data);
}

struct HostFile { origin: u8[..260], start: i64, size: i64 }
fn sync_yaml(root: const u8[:], text: const u8[:], embedded: const u8[:], no_default: bool) -> i64 {
    if root.len == 0 || root.len > 1024 || contains(root, 0) || stat_kind(root, false) != 2 || text.len == 0 || text.len > 1048576 || contains(text, 0) { return 1; }
    var p = registry_val::Pool { .. };
    let doc, err = registry_yaml::parse(p, text);
    if err.len != 0 || !keys_only(p, doc, ["mirrors", "configs"]) { return 1; }
    var trust: Trust[>..] = [];
    let configs = registry_val::obj_get(p, doc, "configs");
    if !trust_yaml(p, configs, trust) { return 1; }
    let group = registry_val::obj_get(p, doc, "mirrors");
    if group >= 0 && (p.vals[group].kind != registry_val::KIND_OBJ || p.vals[group].count > 128) { return 1; }
    var docs: HostFile[>..] = []; var all = str("");
    for id in [group, configs] {
        if id < 0 { continue; }
        var cur = p.vals[id].first;
        while cur >= 0 {
            let e = p.entries[cur]; cur = e.next;
            let host = registry_val::sget(p, e.key);
            if id == configs && registry_val::obj_get(p, group, host) >= 0 { continue; }
            var data = str("");
            let ok = if id == group { mirror_yaml(p, host, e.val, trust, embedded, no_default, data) } else { render_hosts(host, [], trust, [], embedded, false, data) };
            if !ok || data.len + all.len > 8388608 { return 1; }
            let rc = save_hosts(root, host, data, true); if rc != 0 { return rc; }
            docs.push(HostFile { host, all.len, data.len }); all.append(data);
        }
    }
    var listing = str(""); if !list_dir(root, listing) { return 2; }
    var stale: HostFile[>..] = [];
    for name in split(listing, 10) {
        if name.len > 260 || (name != "_default" && !registry(name)) { continue; }
        let origin = if name == "_default" { "*" } else { name };
        var wanted = false;
        for f in docs { if origin == f.origin[..] { wanted = true; break; } }
        if wanted { continue; }
        let dir = str(root, "/", name); if stat_kind(dir, false) != 2 { continue; }
        let file = str(dir, "/hosts.toml");
        if stat_kind(file, false) != 1 || stat_size(file, false) > 1048576 { continue; }
        var old = str(""); if !read_file(file, old) { return 2; }
        if starts_with(old, managed_header()) { stale.push(HostFile { name, 0, 0 }); }
    }
    for f in docs {
        let rc = save_hosts(root, f.origin, all[f.start..f.start + f.size]);
        if rc != 0 { return rc; }
    }
    for f in stale { if !delete_file(str(root, "/", f.origin[..], "/hosts.toml")) { return 2; } }
    return 0;
}

// Spegel distributed OCI mirror request parsing, loop prevention, and peer routing (spegel-org/spegel).
struct SpegelReq {
    kind:   i64       = 0, // 1=manifest, 2=blob
    origin: u8[..260] = "",
    repo:   u8[..255] = "",
    ref:    u8[..128] = "",
}
fn valid_tag(t: const u8[:]) -> bool {
    if t.len == 0 || t.len > 128 || t[0] == '.' || t[0] == '-' { return false; }
    for c in t { if !(word(c) || c == '_' || c == '.' || c == '-') { return false; } }
    return true;
}
fn is_loopback_origin(origin: const u8[:]) -> bool {
    return local_port(origin) || origin == "localhost" || starts_with(origin, "127.") || origin == "[::1]";
}
fn spegel_parse_request(path: const u8[:], query_ns: const u8[:], allow_latest: bool, out: SpegelReq&) -> bool {
    if !starts_with(path, "/v2/") || query_ns.len == 0 || query_ns.len > 260 || !registry(query_ns) || is_loopback_origin(query_ns) { return false; }
    let rest = path[4..];
    var kind: i64 = 0;
    var split_at = -1;
    var seg_len = 0;
    let mpos = find(rest, "/manifests/");
    let bpos = find(rest, "/blobs/");
    if mpos > 0 && bpos < 0 { kind = 1; split_at = mpos; seg_len = 11; }
    else if bpos > 0 && mpos < 0 { kind = 2; split_at = bpos; seg_len = 7; }
    else { return false; }
    let repo = rest[..split_at];
    let ref = rest[split_at + seg_len..];
    if !valid_repo(repo) || ref.len == 0 || ref.len > 128 || contains(ref, '/') { return false; }
    if kind == 2 {
        if !valid_digest(ref) { return false; }
    } else {
        if !valid_digest(ref) && !valid_tag(ref) { return false; }
        if !allow_latest && ref == "latest" { return false; }
    }
    out = SpegelReq { kind: kind, origin: query_ns, repo: repo, ref: ref };
    return true;
}
fn spegel_mirror_allowed(origin: const u8[:], configured_nl: const u8[:]) -> bool {
    if origin.len == 0 || origin.len > 260 || !registry(origin) || is_loopback_origin(origin) { return false; }
    for line in split(configured_nl, '\n') {
        if line.len == 0 { continue; }
        if line == "*" || line == "_default" || line == origin { return true; }
    }
    return false;
}
// Returns: 0=SERVE_LOCAL, 1=PROXY_PEER, 2=MISS_NO_LOOP, 3=MISS_NO_PEERS, -1=invalid.
fn spegel_route_plan(req: const SpegelReq&, is_mirror_header: bool, local_has: bool, peers_nl: const u8[:], peer_out: u8[>..]&) -> i64 {
    if (req.kind != 1 && req.kind != 2) || req.repo.len == 0 || req.ref.len == 0 || peer_out.len != 0 { return -1; }
    if local_has { return 0; }
    if is_mirror_header { return 2; }
    for peer in split(peers_nl, '\n') {
        if peer.len > 0 && registry(peer) {
            peer_out.append(peer);
            return 1;
        }
    }
    return 3;
}
struct PeerEntry {
    active: bool      = false,
    key:    u8[..128] = "",
    peer:   u8[..260] = "",
}
struct SpegelPeerTable {
    entries: PeerEntry[64] = [PeerEntry { .. }; 64],
}
fn spegel_advertise(tbl: SpegelPeerTable&, key: const u8[:], peer: const u8[:]) -> bool {
    if key.len == 0 || key.len > 128 || peer.len == 0 || peer.len > 260 || !registry(peer) { return false; }
    for i in 64 {
        if tbl.entries[i].active && tbl.entries[i].key[..] == key && tbl.entries[i].peer[..] == peer { return true; }
    }
    for i in 64 {
        if !tbl.entries[i].active {
            tbl.entries[i] = PeerEntry { active: true, key: key, peer: peer };
            return true;
        }
    }
    return false;
}
fn spegel_withdraw(tbl: SpegelPeerTable&, key: const u8[:], peer: const u8[:]) -> bool {
    for i in 64 {
        if tbl.entries[i].active && tbl.entries[i].key[..] == key && tbl.entries[i].peer[..] == peer {
            tbl.entries[i] = PeerEntry { .. };
            return true;
        }
    }
    return false;
}
fn spegel_resolve(tbl: const SpegelPeerTable&, key: const u8[:], self_peer: const u8[:], out_nl: u8[>..]&) -> i64 {
    var count: i64 = 0;
    for i in 64 {
        let e = tbl.entries[i];
        if e.active && e.key[..] == key && e.peer[..] != self_peer {
            if count > 0 { out_nl.push('\n'); }
            out_nl.append(e.peer);
            count += 1;
        }
    }
    return count;
}

// ---- github.com/libp2p/go-libp2p Multiaddr & Private Network PSK v1 ----

struct Multiaddr {
    host_kind: u8[..8]   = "ip4",
    host:      u8[..128] = "",
    proto:     u8[..8]   = "tcp",
    port:      i64       = 0,
    quic:      bool      = false,
    peer_id:   u8[..64]  = "",
}

fn valid_b58(s: const u8[:]) -> bool {
    if s.len < 40 || s.len > 64 { return false; }
    for c in s {
        let ok = (c >= '1' && c <= '9') || (c >= 'A' && c <= 'H') || (c >= 'J' && c <= 'N') || (c >= 'P' && c <= 'Z') || (c >= 'a' && c <= 'k') || (c >= 'm' && c <= 'z');
        if !ok { return false; }
    }
    return true;
}

fn valid_ipv4_ma(s: const u8[:], is_loopback: bool&) -> bool {
    var octs: i64[4] = [0; 4];
    var idx:  i64    = 0;
    var pos:  i64    = 0;
    while pos <= s.len {
        var end = pos;
        while end < s.len && s[end] != '.' { end += 1; }
        let part = s[pos..end];
        if idx >= 4 || part.len == 0 || part.len > 3 || (part.len > 1 && part[0] == '0') { return false; }
        var v: i64 = 0;
        for c in part {
            if c < '0' || c > '9' { return false; }
            v = v * 10 + (c - '0');
        }
        if v > 255 { return false; }
        octs[idx] = v;
        idx += 1;
        if end == s.len { break; }
        pos = end + 1;
    }
    if idx != 4 { return false; }
    is_loopback = octs[0] == 127 || (octs[0] == 0 && octs[1] == 0 && octs[2] == 0 && octs[3] == 0);
    return true;
}

fn valid_dns4_ma(s: const u8[:], is_loopback: bool&) -> bool {
    if s.len == 0 || s.len > 128 || s[0] == '.' || s[0] == '-' || s[s.len - 1] == '.' || s[s.len - 1] == '-' { return false; }
    for c in s {
        if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.') { return false; }
    }
    is_loopback = s == "localhost";
    return true;
}

fn multiaddr_parse(text: const u8[:], allow_loopback: bool, out: Multiaddr&) -> bool {
    if text.len < 50 || text.len > 256 || text[0] != '/' || contains(text, 0) { return false; }
    var parts: u8[..128][8] = [""; 8];
    var n:     i64          = 0;
    var pos:   i64          = 1;
    while pos <= text.len {
        var end = pos;
        while end < text.len && text[end] != '/' { end += 1; }
        let seg = text[pos..end];
        if seg.len == 0 || seg.len > 128 || n >= 8 { return false; }
        parts[n] = seg;
        n += 1;
        if end == text.len { break; }
        pos = end + 1;
    }
    if n != 6 && n != 7 { return false; }
    let hk = parts[0][..];
    let host = parts[1][..];
    let proto = parts[2][..];
    let pstr = parts[3][..];
    if hk != "ip4" && hk != "dns4" { return false; }
    var loopb = false;
    if hk == "ip4" { if !valid_ipv4_ma(host, loopb) { return false; } }
    else { if !valid_dns4_ma(host, loopb) { return false; } }
    if loopb && !allow_loopback { return false; }
    if proto != "tcp" && proto != "udp" { return false; }
    if pstr.len == 0 || pstr.len > 5 { return false; }
    var port: i64 = 0;
    for c in pstr {
        if c < '0' || c > '9' { return false; }
        port = port * 10 + (c - '0');
    }
    if port < 1 || port > 65535 { return false; }
    var quic = false;
    var p2p_idx: i64 = 4;
    if n == 7 {
        if proto != "udp" || parts[4][..] != "quic-v1" { return false; }
        quic = true;
        p2p_idx = 5;
    } else if proto == "udp" {
        return false;
    }
    if parts[p2p_idx][..] != "p2p" { return false; }
    let pid = parts[p2p_idx + 1][..];
    if !valid_b58(pid) { return false; }
    out = Multiaddr { host_kind: hk, host: host, proto: proto, port: port, quic: quic, peer_id: pid };
    return true;
}

fn multiaddr_format(ma: const Multiaddr&, out: u8[>..]&) -> bool {
    if ma.port < 1 || ma.port > 65535 || !valid_b58(ma.peer_id[..]) { return false; }
    out.clear();
    if ma.quic {
        format(out, "/", ma.host_kind[..], "/", ma.host[..], "/udp/", ma.port, "/quic-v1/p2p/", ma.peer_id[..]);
    } else {
        format(out, "/", ma.host_kind[..], "/", ma.host[..], "/", ma.proto[..], "/", ma.port, "/p2p/", ma.peer_id[..]);
    }
    return true;
}

fn hex_nibble_ma(c: u8) -> i32 {
    if c >= '0' && c <= '9' { return (c - '0') as i32; }
    if c >= 'a' && c <= 'f' { return (c - 'a') as i32 + 10; }
    if c >= 'A' && c <= 'F' { return (c - 'A') as i32 + 10; }
    return -1;
}

fn libp2p_psk_parse(text: const u8[:], key_out: u8[32]&) -> bool {
    let hdr = "/key/swarm/psk/1.0.0/\n/base16/\n";
    if !starts_with(text, hdr) { return false; }
    var rest = text[hdr.len..];
    while rest.len > 0 && (rest[rest.len - 1] == '\n' || rest[rest.len - 1] == '\r') {
        rest = rest[..rest.len - 1];
    }
    if rest.len != 64 { return false; }
    var tmp: u8[32] = [0; 32];
    var all_zero = true;
    for i in 32 {
        let hi = hex_nibble_ma(rest[2 * i]);
        let lo = hex_nibble_ma(rest[2 * i + 1]);
        if hi < 0 || lo < 0 { return false; }
        let b = ((hi << 4) | lo) as u8;
        tmp[i] = b;
        if b != 0 { all_zero = false; }
    }
    if all_zero { return false; }
    for i in 32 { key_out[i] = tmp[i]; }
    return true;
}

fn libp2p_psk_format(key: const u8[32]&, out: u8[>..]&) -> bool {
    var zero_key = true;
    for i in 32 { if key[i] != 0 { zero_key = false; } }
    if zero_key { return false; }
    let hex = "0123456789abcdef";
    out.clear();
    out.append("/key/swarm/psk/1.0.0/\n/base16/\n");
    for i in 32 {
        out.push(hex[(key[i] >> 4) as i64]);
        out.push(hex[(key[i] & 15) as i64]);
    }
    out.push('\n');
    return true;
}
