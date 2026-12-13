import std;
import container_registry from "..";
fn law(index: i64, expected: bool, actual: bool, post: bool) {
    print(index, " ", if expected { 1 } else { 0 }, " ", if actual { 1 } else { 0 }, " ", if post { 1 } else { 0 });
}
fn main() { let hashes = ["sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "sha256:ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb", "sha256:961b6dd3ede3cb8ecbaacbd68de040cd78eb2ed5889130cceb4c49268ea4d506", "sha256:9834876dcfb05cb167a5c24953eba58c4ac89b1adf57f28f2f9d09af107ee8f0", "sha256:61be55a8e2f6b4e172338bddf184d6dbee29c98853e0a0485ecee7f27b9af0b4", "sha256:ed968e840d10d2d313a870bc131a4e2c311d7ad09bdf32b3418147221f51a6e2", "sha256:ed02457b5c41d964dbd2f2a609d63fe1bb7528dbe55e1abf5b52c249cd735797", "sha256:e46240714b5db3a23eee60479a623efba4d633d27fe4f03c904b9e219a7fbe60", "sha256:1f3ce40415a2081fa3eee75fc39fff8e56c22270d1a978a7249b592dcebd20b4", "sha256:f2aca93b80cae681221f0445fa4e2cae8a1f9f8fa1e1741d9639caad222f537d"];
    var n = 0;
    for length in 10 { for size in 11 { for idx in 10 {
        var data = str(""); for j in length { data.push(97); }
        var out = str("old"); let ok = length == size && idx == length;
        let rc = container_registry::verify_blob(data, hashes[idx], size, out);
        law(n, ok, rc == 0, if ok { out[..] == str("old", data) } else { out[..] == "old" }); n += 1;
    } } }
    let hosts = ["docker.io", "registry-1.docker.io", "localhost:443", "localhost:5100", "127.0.0.2:5000", "[::1]:8080", "r.test:5000"];
    let schemes = ["", "http://", "https://"];
    let paths = ["", "/", "/v2", "/prefix"];
    for i in hosts.len { for j in schemes.len { for k in paths.len { for internal in 2 {
        let input = str(schemes[j], hosts[i], paths[k]);
        let ep_host = if internal == 1 { hosts[i] } else { "" };
        let proto = if j == 1 || (j == 0 && i >= 3 && i <= 5 && internal == 0) { "http://" } else { "https://" };
        let url = str(proto, if i == 0 { "registry-1.docker.io" } else { hosts[i] }, if k == 3 { "/prefix" } else { "/v2" });
        var ep = container_registry::Endpoint { .. };
        let ok = container_registry::endpoint(input, ep_host, ep);
        law(n, true, ok, ep.url[..] == url && ep.registry_name[..] == (if i == 1 { "docker.io" } else { hosts[i] }) && ep.override_path == (k == 3) && ep.embedded == (internal == 1)); n += 1;
    } } } }
    let invalid = ["", "ftp://bad", "http://", "a:0", "a:65536", "a:-1", "a:", "a/b?query", "a/#fragment", "name@host", "a/../path", "[:::1]", "host\nbad", "-host", "x:123456", "x/\"oops"];
    for bad in invalid {
        var ep = container_registry::Endpoint { url: "old", .. };
        let ok = container_registry::endpoint(bad, "", ep);
        law(n, false, ok, ep.url[..] == "old"); n += 1;
    }
    for i in 3 { for cert in 2 { for key in 2 { for local in 2 { for fallback in 2 { for scheme in 3 {
        let target = if i == 0 { "r.test" } else if i == 1 { "other.test" } else { "origin.test" };
        let tls = container_registry::Trust { host: target, ca: "/trusted.pem", cert: if cert == 1 { "/c" } else { "" }, key: if key == 1 { "/k" } else { "" } };
        let mirror = str(schemes[scheme], "r.test");
        let rule = container_registry::Rewrite { "^a/(.*)", "b/$1" };
        var data = str("old");
        let ok = container_registry::render_hosts("origin.test", [mirror[..], mirror[..]], [tls], [rule], if local == 1 { "r.test" } else { "" }, fallback == 0, data);
        let want = cert == key && !(scheme == 1 && i == 0);
        var post = data == "old";
        if ok {
            let visible = i == 0 || (i == 2 && fallback == 1);
            let pos = find(data, "[host.\"");
            post = pos >= 0;
            post = post && (find(data, "/trusted.pem") >= 0) == visible && (find(data, "client = ") >= 0) == (visible && cert == 1);
            post = post && (find(data, "server = ") >= 0) == (fallback == 1) && (find(data, ".rewrite]") >= 0) == (local == 0);
            let marker = "capabilities = [\"pull\", \"resolve\"]";
            let first = find(data, marker);
            post = post && first >= 0 && find(data[first + 1..], marker) == -1;
        }
        law(n, want, ok, post); n += 1;
    } } } } } }
    for mode in 4 { for cert in 2 { for key in 2 { for policy in 3 { for repeat in 2 {
        var text = str("mirrors:\n  upstream.test:\n    endpoint:\n      - \"https://r.test/v2\"\nconfigs:\n  r.test:\n    tls:\n");
        let path = if mode == 0 { "/ca.pem" } else if mode == 1 { "relative" } else if mode == 2 { "/with space.pem" } else { "/a\\nb" };
        text.append(str("      ca_file: \"", path, "\"\n"));
        if repeat == 1 { text.append("      ca_file: /other.pem\n"); }
        if cert == 1 { text.append("      cert_file: /cert.pem\n"); }
        if key == 1 { text.append("      key_file: /key.pem\n"); }
        if policy == 1 { text.append("      insecure_skip_verify: false\n"); }
        if policy == 2 { text.append("      insecure_skip_verify: true\n"); }
        var result = str("old");
        let ok = container_registry::hosts_yaml(text, "upstream.test", "", true, result);
        let want = repeat == 0 && (mode == 0 || mode == 2) && cert == key && policy != 2;
        let post = if want { find(result, path) >= 0 && (find(result, "client = ") >= 0) == (cert == 1) && find(result, "skip_verify") < 0 } else { result == "old" };
        law(n, want, ok, post); n += 1;
    } } } } }

    // 1524..1555 (32): spegel_parse_request across path, origin, allow_latest.
    let dig = "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let p2 = str("/v2/rancher/pause/manifests/", dig);
    let p3 = str("/v2/rancher/pause/blobs/", dig);
    let sp_paths = [
        "/v2/rancher/pause/manifests/v3.9",
        "/v2/rancher/pause/manifests/latest",
        p2[..],
        p3[..],
        "/v2/rancher/pause/blobs/not-a-digest",
        "/v1/rancher/pause/manifests/v1",
        "/v2/../bad/manifests/v1",
        "/v2/rancher/pause/manifests/v1/extra",
    ];
    let sp_origins = ["docker.io", "localhost:5001"];
    for pi in 8 { for oi in 2 { for al in 2 {
        var req = container_registry::SpegelReq { repo: "keep", .. };
        let ok = container_registry::spegel_parse_request(sp_paths[pi], sp_origins[oi], al == 1, req);
        let want = oi == 0 && (pi == 0 || pi == 2 || pi == 3 || (pi == 1 && al == 1));
        let post = if want { req.origin[..] == "docker.io" && req.kind == (if pi == 3 { 2 } else { 1 }) } else { req.repo[..] == "keep" };
        law(n, want, ok, post); n += 1;
    } } }

    // 1556..1571 (16): spegel_mirror_allowed (exact, wildcard, loopback always blocked).
    let mo_orig = ["docker.io", "ghcr.io", "localhost:5001", "127.0.0.1:5001"];
    let mo_cfgs = ["docker.io", "*", "_default", "quay.io"];
    for oi in 4 { for ci in 4 {
        let got = container_registry::spegel_mirror_allowed(mo_orig[oi], mo_cfgs[ci]);
        let want = oi < 2 && (ci == 1 || ci == 2 || (oi == 0 && ci == 0));
        law(n, want, got, true); n += 1;
    } }

    // 1572..1603 (32): spegel_route_plan (local_has x is_mirror_header x has_peers x req_kind).
    for lh in 2 { for mh in 2 { for hp in 2 { for rk in 4 {
        let req = container_registry::SpegelReq {
            kind:   if rk == 3 { 0 } else if rk == 2 { 2 } else { 1 },
            origin: "docker.io", repo: "rancher/pause", ref: dig,
        };
        let peers = if hp == 1 { "10.0.0.2:5001\n10.0.0.3:5001" } else { "" };
        var peer = str("");
        let rc = container_registry::spegel_route_plan(req, mh == 1, lh == 1, peers, peer);
        let want_rc: i64 = if rk == 3 { -1 }
            else if lh == 1 { 0 }
            else if mh == 1 { 2 }
            else if hp == 1 { 1 }
            else { 3 };
        let post = if want_rc == 1 { peer[..] == "10.0.0.2:5001" } else { peer.len == 0 };
        law(n, want_rc >= 0, rc == want_rc && rc >= 0, post); n += 1;
    } } } }

    // 1604..1619 (16): SpegelPeerTable advertise/dedupe/resolve(exclude self)/withdraw.
    for i in 16 {
        var tbl = container_registry::SpegelPeerTable { .. };
        let a1 = container_registry::spegel_advertise(tbl, dig, "10.0.0.2:5001");
        let a2 = container_registry::spegel_advertise(tbl, dig, "10.0.0.2:5001"); // dedupe
        let a3 = container_registry::spegel_advertise(tbl, dig, if i % 4 == 3 { "bad?peer" } else { "10.0.0.3:5001" });
        let w = if i % 2 == 1 { container_registry::spegel_withdraw(tbl, dig, "10.0.0.2:5001") } else { true };
        var res = str("");
        let cnt = container_registry::spegel_resolve(tbl, dig, if i >= 8 { "10.0.0.3:5001" } else { "10.0.0.9:5001" }, res);
        let has2 = i % 2 == 0;
        let has3 = i % 4 != 3 && i < 8;
        let want_cnt: i64 = (if has2 { 1 } else { 0 }) + (if has3 { 1 } else { 0 });
        law(n, true, a1 && a2 && (a3 == (i % 4 != 3)) && w && cnt == want_cnt, true); n += 1;
    }

    // 1620..1651 (32): libp2p Multiaddr parse/format
    let good_pid = "12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN";
    let bad_pid = "0OIlbadpeer";
    for hi in 4 {
        for pi in 2 {
            for pt in 2 {
                for alb in 2 {
                    let hseg = if hi == 0 { "/ip4/10.0.0.5" } else if hi == 1 { "/ip4/127.0.0.1" } else if hi == 2 { "/dns4/node1.local" } else { "/ip4/999.0.0.1" };
                    let tseg = if pi == 0 { "/tcp/5001" } else { "/udp/5001/quic-v1" };
                    let pids = if pt == 0 { good_pid } else { bad_pid };
                    let raw = str(hseg, tseg, "/p2p/", pids);
                    var ma = container_registry::Multiaddr { port: 99, .. };
                    let ok = container_registry::multiaddr_parse(raw[..], alb == 1, ma);
                    let want = pt == 0 && (hi == 0 || hi == 2 || (hi == 1 && alb == 1));
                    var post = !ok && ma.port == 99;
                    if ok {
                        var rt = str("");
                        post = container_registry::multiaddr_format(ma, rt) && rt[..] == raw[..];
                    }
                    law(n, want, ok, post); n += 1;
                }
            }
        }
    }

    // 1652..1683 (32): libp2p PSK v1 parse/format + all-zero weak key rejection
    let psk_bodies: const u8[:][] = [
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "0000000000000000000000000000000000000000000000000000000000000001",
        "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
        "0123456789abcdef",
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef00",
    ];
    for bi in 8 {
        for hdr_ok in 2 {
            for nl in 2 {
                let hdr = if hdr_ok == 1 { "/key/swarm/psk/1.0.0/\n/base16/\n" } else { "/key/swarm/psk/2.0.0/\n/base16/\n" };
                let raw = str(hdr, psk_bodies[bi], if nl == 1 { "\n" } else { "" });
                var key: u8[32] = [7; 32];
                let ok = container_registry::libp2p_psk_parse(raw[..], key);
                let want = hdr_ok == 1 && bi < 4;
                var post = !ok && key[0] == 7;
                if ok {
                    var out = str("");
                    post = container_registry::libp2p_psk_format(key, out) && find(out[..], psk_bodies[bi]) >= 0;
                }
                law(n, want, ok, post); n += 1;
            }
        }
    }
}
