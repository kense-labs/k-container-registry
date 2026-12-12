import std;
import container_registry from "..";
import net;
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
    print("E2E OK");
}
