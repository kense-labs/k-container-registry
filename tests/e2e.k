import std;
import container_registry from "..";
import net;
import os;
fn trial(l: i64, mode: i64) {
    let c = net::connect_tcp("127.0.0.1", net::local_port(l), 1000); assert(c > 0);
    let peer = net::accept(l, 1000); assert(peer > 0); defer net::close(peer);
    assert(net::set_timeout(peer, 1000, 1000));
    let digest = "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let repo = if mode == 6 { "../x" } else { "rancher/mirrored-pause" };
    if mode != 5 && mode != 6 {
        let status = if mode == 1 { "404 Not Found" } else { "200 OK" };
        let hash = if mode == 2 { "sha256:incorrect" } else { digest };
        let body = if mode == 3 { "abd" } else { "abc" };
        let msg = str("HTTP/1.1 ", status, "\r\nDocker-Content-Digest: ", hash, "\r\nContent-Length: 3\r\n\r\n", body);
        assert(net::write(peer, msg) == msg.len);
    }
    var out = str("keep");
    let rc = container_registry::get_blob(c, "localhost:5000", repo, digest, if mode == 4 { 2 } else { 3 }, if mode == 5 { 20 } else { 1000 }, out);
    let results = [0, 404, 4, 4, 3, 5, 1, 0];
    assert(rc == results[mode] && (if rc == 0 { out[..] == "keepabc" } else { out[..] == "keep" }));
    var req = str(""); loop { let n = net::read(peer, req, 256); assert(n >= 0); if n == 0 { break; } }
    if mode == 6 { assert(req.len == 0); } else {
        let expected = str("GET /v2/", repo, "/blobs/", digest, " HTTP/1.1\r\nHost: localhost:5000\r\nConnection: close\r\n\r\n");
        assert(req[..] == expected[..]);
    }
}
fn main() { let l = net::listen_tcp("127.0.0.1", 0); assert(l > 0); defer net::close(l);
    for i in 8 { trial(l, i); }
    let root = str("mirror-", random_seed()); assert(make_dir(root));
    let text = """
    mirrors:
      "app.test:5001":
        endpoint:
          - "https://mirror.test"
          - "mirror.test/v2"
          - "https://cache.test/custom"
        rewrite:
          "^source/(.*)": "kense/$1"
      "*":
        endpoint: ["mirror.test"]
    configs:
      "mirror.test":
        tls:
          ca_file: "/ca.pem"
          cert_file: "/client.pem"
          key_file: "/client.key"
    """;
    let file = str(root, "/app.test:5001/hosts.toml");
    let fallback = str(root, "/_default/hosts.toml");
    let mirror = str(root, "/mirror.test/hosts.toml");
    for i in 2 { assert(container_registry::sync_yaml(root, text, "cache.test", true) == 0); }
    var orig = str(""); assert(read_file(file, orig) && file_exists(fallback) && file_exists(mirror));
    assert(find(orig, "server = ") < 0 && find(orig, "override_path = true") >= 0 && find(orig, "client = [[\"/client.pem\", \"/client.key\"]]") >= 0);
    let at = find(orig, "[host.\"https://cache.test/custom\"]"); assert(at > 0 && find(orig[at..], ".rewrite") < 0 && find(orig[at..], "/client.pem") < 0);
    assert(find(orig[..at], "\"^source/(.*)\" = \"kense/$1\"") >= 0);
    let handmade = str(root, "/user.test"); let user = str(handmade, "/hosts.toml");
    assert(make_dir(handmade) && write_file(user, "# managed by user\n"));
    let conflict = "mirrors:\n  app.test:5001:\n    endpoint: [new.test]\n  user.test:\n    endpoint: [x.test]\n";
    assert(container_registry::sync_yaml(root, conflict, "", false) == 3);
    var unchanged = str(""); assert(read_file(file, unchanged) && unchanged == orig);
    let errors = ["mirrors: []", "mirrors:\n  x.test:\n    endpoint: [bad?host]", "mirrors: {}\nmirrors: {}\n", "configs:\n  x.test:\n    tls:\n      cert_file: /unpaired", "configs:\n  x.test:\n    tls:\n      insecure_skip_verify: true", "mirrors:\n  ../x:\n    endpoint: [x.test]"];
    for bad in errors {
        assert(container_registry::sync_yaml(root, bad, "", false) == 1);
        var after = str(""); assert(read_file(file, after) && after == orig);
    }
    let sibling = str(root, "/mirror.test/owner"); assert(write_file(sibling, "keep"));
    assert(container_registry::sync_yaml(root, "mirrors: {}\n", "", false) == 0);
    assert(!file_exists(file) && !file_exists(fallback) && !file_exists(mirror));
    var owned = str(""); assert(read_file(user, owned) && owned == "# managed by user\n" && file_exists(sibling));
    assert(delete_file(user) && delete_file(sibling) && delete_dir(handmade));
    for name in ["mirror.test", "_default", "app.test:5001"] { assert(delete_dir(str(root, "/", name))); }
    assert(delete_dir(root));

    // Spegel distributed OCI mirror routing checks.
    var sreq = container_registry::SpegelReq { .. };
    let dig = "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    assert(container_registry::spegel_parse_request(str("/v2/rancher/mirrored-pause/blobs/", dig), "docker.io", false, sreq) && sreq.kind == 2);
    assert(!container_registry::spegel_parse_request("/v2/rancher/mirrored-pause/manifests/latest", "docker.io", false, sreq));
    assert(container_registry::spegel_parse_request("/v2/rancher/mirrored-pause/manifests/latest", "docker.io", true, sreq) && sreq.kind == 1);
    assert(container_registry::spegel_mirror_allowed("docker.io", "docker.io\nghcr.io") && !container_registry::spegel_mirror_allowed("127.0.0.1:5001", "*"));
    var tbl = container_registry::SpegelPeerTable { .. };
    assert(container_registry::spegel_advertise(tbl, dig, "10.0.0.2:5001") && container_registry::spegel_advertise(tbl, dig, "10.0.0.3:5001"));
    var peers = str("");
    assert(container_registry::spegel_resolve(tbl, dig, "10.0.0.2:5001", peers) == 1 && peers[..] == "10.0.0.3:5001");
    var chosen = str("");
    assert(container_registry::spegel_route_plan(sreq, false, false, peers, chosen) == 1 && chosen[..] == "10.0.0.3:5001");
    chosen.clear();
    assert(container_registry::spegel_route_plan(sreq, true, false, peers, chosen) == 2 && chosen.len == 0);
    assert(container_registry::spegel_withdraw(tbl, dig, "10.0.0.3:5001"));

    // libp2p Multiaddr & Private Network PSK v1
    let pid = "12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN";
    var ma = container_registry::Multiaddr { .. };
    assert(container_registry::multiaddr_parse(str("/ip4/10.0.0.2/tcp/5001/p2p/", pid), false, ma));
    assert(ma.port == 5001 && !ma.quic);
    var ma_s = str("");
    assert(container_registry::multiaddr_format(ma, ma_s) && ma_s[..] == str("/ip4/10.0.0.2/tcp/5001/p2p/", pid)[..]);
    assert(!container_registry::multiaddr_parse(str("/ip4/127.0.0.1/tcp/5001/p2p/", pid), false, ma));
    assert(container_registry::multiaddr_parse(str("/ip4/10.0.0.2/udp/5001/quic-v1/p2p/", pid), false, ma) && ma.quic);
    var psk_k: u8[32] = [0; 32];
    let good_psk = "/key/swarm/psk/1.0.0/\n/base16/\n0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n";
    let zero_psk = "/key/swarm/psk/1.0.0/\n/base16/\n0000000000000000000000000000000000000000000000000000000000000000\n";
    assert(container_registry::libp2p_psk_parse(good_psk, psk_k) && psk_k[0] == 1 && psk_k[31] == 0xef);
    assert(!container_registry::libp2p_psk_parse(zero_psk, psk_k));
    var psk_out = str("");
    assert(container_registry::libp2p_psk_format(psk_k, psk_out) && psk_out[..] == good_psk);
    print("E2E OK");
}
