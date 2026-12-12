namespace container_registry;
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
