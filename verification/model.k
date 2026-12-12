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
}
