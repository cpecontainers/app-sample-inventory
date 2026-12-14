//! What is installed on the gateway, read from its root filesystem as the
//! app sees it mounted (read-only) and from the kernel it shares.
//!
//! Three sources, in the order they are trusted:
//!
//! - the package databases the firmware keeps: opkg (OpenWrt, prplOS and
//!   others built with it), dpkg and apk;
//! - the kernel's own release string;
//! - version strings inside the gateway's executables and libraries, for
//!   the components most often behind a gateway's vulnerabilities. Files
//!   are read, never run.
//!
//! A component a package database already names is not reported again
//! from a version string.

use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq)]
pub struct Component {
    /// `kernel`, `package` or `binary`.
    pub kind: &'static str,
    pub name: String,
    pub version: String,
    /// How it was found: `uname`, `opkg`, `dpkg`, `apk`, or the file its
    /// version string was read from.
    pub source: String,
    pub purl: String,
    /// The SHA-256 of the file a `binary` entry was read from; empty for
    /// the others.
    pub sha256: String,
}

#[derive(Debug, Default, PartialEq)]
pub struct Inventory {
    pub os: String,
    /// The firmware's own version, from its data model when it answers.
    pub firmware: String,
    /// The build as the release files name it: OpenWrt's revision, or
    /// os-release's BUILD_ID or VERSION_ID.
    pub build: String,
    pub kernel: String,
    /// False when no host filesystem is mounted: only the kernel is known.
    pub host: bool,
    pub components: Vec<Component>,
    /// The SHA-256 of one line per executable and library read, in order,
    /// "PATH SHA256": the same on every gateway of one firmware build
    /// unless one of them has been changed.
    pub executable_digest: String,
    pub executable_count: usize,
}

/// Version strings that name a component, as `(name, marker)`: the
/// version follows the marker directly. Each marker is how the component
/// prints its own version, so the same bytes are in every build of it.
const MARKERS: &[(&str, &[u8])] = &[
    ("openssl", b"OpenSSL "),
    ("busybox", b"BusyBox v"),
    ("dropbear", b"dropbear_"),
    ("dnsmasq", b"dnsmasq-"),
    ("curl", b"libcurl/"),
    ("hostapd", b"hostapd v"),
    ("wpa_supplicant", b"wpa_supplicant v"),
    ("mbedtls", b"Mbed TLS "),
    ("mbedtls", b"mbed TLS "),
    ("lighttpd", b"lighttpd/"),
    ("openvpn", b"OpenVPN "),
    ("zlib", b"deflate "),
];

/// Where executables and libraries live, and how deep to look under each.
const DIRS: &[(&str, usize)] = &[
    ("bin", 1),
    ("sbin", 1),
    ("usr/bin", 1),
    ("usr/sbin", 1),
    ("lib", 2),
    ("usr/lib", 2),
];
const MAX_FILES: usize = 5000;
const MAX_FILE_BYTES: u64 = 32 * 1024 * 1024;

fn read(root: &Path, rel: &str) -> Option<String> {
    fs::read_to_string(root.join(rel)).ok()
}

/// `KEY="value"` lines, as os-release and openwrt_release write them.
fn shell_var(text: &str, key: &str) -> Option<String> {
    text.lines().find_map(|l| {
        let v = l.strip_prefix(key)?.strip_prefix('=')?;
        let v = v.trim().trim_matches(|c| c == '"' || c == '\'');
        (!v.is_empty()).then(|| v.to_string())
    })
}

fn purl_safe(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"._-~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// Package databases: opkg and dpkg keep stanzas of `Key: value` lines;
/// apk keeps `P:` and `V:` lines.
fn packages(root: &Path, os_id: &str) -> Vec<Component> {
    let mut out = Vec::new();
    for (path, source) in [
        ("usr/lib/opkg/status", "opkg"),
        ("var/lib/opkg/status", "opkg"),
        ("var/lib/dpkg/status", "dpkg"),
    ] {
        let Some(text) = read(root, path) else {
            continue;
        };
        for stanza in text.split("\n\n") {
            let field = |k: &str| {
                stanza.lines().find_map(|l| {
                    l.strip_prefix(k)
                        .and_then(|v| v.strip_prefix(": "))
                        .map(str::trim)
                })
            };
            // "Status: WANT FLAG STATE": the state word is "installed"
            // exactly, and "not-installed" is not.
            let installed =
                field("Status").is_none_or(|s| s.split_whitespace().last() == Some("installed"));
            if let (Some(name), Some(version), true) =
                (field("Package"), field("Version"), installed)
            {
                let purl = if source == "dpkg" {
                    format!(
                        "pkg:deb/{}/{}@{}",
                        purl_safe(os_id),
                        purl_safe(name),
                        purl_safe(version)
                    )
                } else {
                    format!("pkg:generic/{}@{}", purl_safe(name), purl_safe(version))
                };
                out.push(Component {
                    kind: "package",
                    name: name.to_string(),
                    version: version.to_string(),
                    source: source.to_string(),
                    purl,
                    sha256: String::new(),
                });
            }
        }
        if !out.is_empty() {
            return out;
        }
    }
    if let Some(text) = read(root, "lib/apk/db/installed") {
        for stanza in text.split("\n\n") {
            let field = |k: &str| stanza.lines().find_map(|l| l.strip_prefix(k));
            if let (Some(name), Some(version)) = (field("P:"), field("V:")) {
                out.push(Component {
                    kind: "package",
                    name: name.to_string(),
                    version: version.to_string(),
                    source: "apk".into(),
                    sha256: String::new(),
                    purl: format!(
                        "pkg:apk/{}/{}@{}",
                        purl_safe(os_id),
                        purl_safe(name),
                        purl_safe(version)
                    ),
                });
            }
        }
    }
    out
}

fn is_elf(path: &Path) -> bool {
    let mut magic = [0u8; 4];
    fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut magic))
        .is_ok()
        && magic == *b"\x7fELF"
}

fn files(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    fn walk(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        let mut entries: Vec<_> = entries.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            if out.len() >= MAX_FILES {
                return;
            }
            // Symbolic links are skipped: busybox's hundreds of applets
            // are links to one file, read once under its own name.
            let Ok(meta) = fs::symlink_metadata(e.path()) else {
                continue;
            };
            if meta.is_dir() && depth > 1 {
                walk(&e.path(), depth - 1, out);
            } else if meta.is_file() && meta.len() <= MAX_FILE_BYTES && is_elf(&e.path()) {
                out.push(e.path());
            }
        }
    }
    for (dir, depth) in DIRS {
        walk(&root.join(dir), *depth, &mut out);
    }
    out
}

/// The version after a marker: it starts with a digit and runs while the
/// characters belong in a version.
fn version_at(buf: &[u8]) -> Option<String> {
    if !buf.first()?.is_ascii_digit() {
        return None;
    }
    let end = buf
        .iter()
        .position(|b| !(b.is_ascii_alphanumeric() || b"._+-".contains(b)))
        .unwrap_or(buf.len())
        .min(32);
    let v = std::str::from_utf8(&buf[..end])
        .ok()?
        .trim_end_matches(['.', '-']);
    // A version has at least one dot: "3.0.15", not "3".
    v.contains('.').then(|| v.to_string())
}

/// The components named in one file and the file's SHA-256, read in
/// pieces so a large library never sits whole in memory.
fn markers_in(path: &Path) -> (Vec<(&'static str, String)>, String) {
    const CHUNK: usize = 64 * 1024;
    const OVERLAP: usize = 64;
    let Ok(mut f) = fs::File::open(path) else {
        return (Vec::new(), String::new());
    };
    let mut hash = crate::sha256::Sha256::default();
    let mut found: Vec<(&'static str, String)> = Vec::new();
    let mut buf = vec![0u8; CHUNK + OVERLAP];
    let mut carry = 0;
    loop {
        let n = match f.read(&mut buf[carry..]) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        hash.update(&buf[carry..carry + n]);
        let data = &buf[..carry + n];
        for (name, marker) in MARKERS {
            if found.iter().any(|(n, _)| n == name) {
                continue;
            }
            let mut from = 0;
            while let Some(i) = find(&data[from..], marker) {
                let at = from + i + marker.len();
                // OpenSSL names its own build "OpenSSL 3.0.21 19 Aug 2025"; a
                // shorter "OpenSSL 3.0" is another program's requirement,
                // not a copy of OpenSSL.
                let ok = |v: &String| *name != "openssl" || v.matches('.').count() >= 2;
                if let Some(v) = version_at(&data[at..]).filter(ok) {
                    found.push((name, v));
                    break;
                }
                from = at;
            }
        }
        let keep = (carry + n).min(OVERLAP);
        let tail_start = carry + n - keep;
        buf.copy_within(tail_start..carry + n, 0);
        carry = keep;
    }
    // Reading hundreds of the firmware's files would otherwise fill the
    // page cache, which a container's memory accounting counts as the
    // app's. The app never reads a file twice, so the cache is no use.
    use std::os::unix::io::AsRawFd;
    // SAFETY: an advisory call on a descriptor this function owns.
    unsafe {
        libc::posix_fadvise(f.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED);
    }
    (found, hash.hex())
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

pub fn scan(root: &Path, host: bool) -> Inventory {
    let kernel = fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let mut inv = Inventory {
        kernel: kernel.clone(),
        host,
        ..Inventory::default()
    };
    if !kernel.is_empty() {
        inv.components.push(Component {
            kind: "kernel",
            name: "linux".into(),
            version: kernel.clone(),
            source: "uname".into(),
            purl: format!("pkg:generic/linux@{}", purl_safe(&kernel)),
            sha256: String::new(),
        });
    }
    if !host {
        return inv;
    }
    let os_release = read(root, "etc/os-release").or_else(|| read(root, "usr/lib/os-release"));
    let openwrt = read(root, "etc/openwrt_release");
    let os_id = os_release
        .as_deref()
        .and_then(|t| shell_var(t, "ID"))
        .unwrap_or_else(|| "linux".into());
    inv.os = os_release
        .as_deref()
        .and_then(|t| shell_var(t, "PRETTY_NAME"))
        .or_else(|| {
            openwrt
                .as_deref()
                .and_then(|t| shell_var(t, "DISTRIB_DESCRIPTION"))
        })
        .unwrap_or_default();
    inv.build = openwrt
        .as_deref()
        .and_then(|t| shell_var(t, "DISTRIB_REVISION"))
        .or_else(|| os_release.as_deref().and_then(|t| shell_var(t, "BUILD_ID")))
        .or_else(|| {
            os_release
                .as_deref()
                .and_then(|t| shell_var(t, "VERSION_ID"))
        })
        .unwrap_or_default();

    let pkgs = packages(root, &os_id);
    let packaged: Vec<(String, String)> = pkgs
        .iter()
        .map(|c| (c.name.clone(), c.version.clone()))
        .collect();
    inv.components.extend(pkgs);
    let mut seen: HashSet<(&'static str, String)> = HashSet::new();
    let mut listing = String::new();
    for path in files(root) {
        let shown = Path::new("/").join(path.strip_prefix(root).unwrap_or(&path));
        let (found, sha) = markers_in(&path);
        listing.push_str(&format!("{} {sha}\n", shown.display()));
        inv.executable_count += 1;
        for (name, version) in found {
            // Each distinct version once: a library and its tools carry the
            // same marker, but a copy linked statically into one program
            // can be a different version from the shared library, and both
            // matter. A package of the same name and version already names
            // it. A package under another name (libopenssl3 for openssl)
            // does not: the binary's entry names the upstream project,
            // which is what vulnerability records are filed against.
            if !seen.insert((name, version.clone())) {
                continue;
            }
            if packaged
                .iter()
                .any(|(n, v)| n == name && v.starts_with(&version))
            {
                continue;
            }
            inv.components.push(Component {
                kind: "binary",
                name: name.to_string(),
                purl: format!("pkg:generic/{}@{}", name, purl_safe(&version)),
                version,
                source: shown.display().to_string(),
                sha256: sha.clone(),
            });
        }
    }
    inv.executable_digest = crate::sha256::hex(listing.as_bytes());
    inv
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root() -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "inventory-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn put(root: &Path, rel: &str, bytes: &[u8]) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, bytes).unwrap();
    }

    fn elf(body: &[u8]) -> Vec<u8> {
        let mut v = b"\x7fELF\x01\x01\x01\0".to_vec();
        v.extend_from_slice(&[0u8; 100]);
        v.extend_from_slice(body);
        v
    }

    #[test]
    fn opkg_status_names_installed_packages() {
        let r = root();
        put(&r, "usr/lib/opkg/status", b"Package: dnsmasq\nVersion: 2.90-r4\nStatus: install user installed\n\nPackage: gone\nVersion: 1.0\nStatus: deinstall ok not-installed\n\nPackage: busybox\nVersion: 1.36.1-r2\nStatus: install ok installed\n");
        let p = packages(&r, "openwrt");
        assert_eq!(p.len(), 2);
        assert_eq!(
            (
                p[0].name.as_str(),
                p[0].version.as_str(),
                p[0].purl.as_str()
            ),
            ("dnsmasq", "2.90-r4", "pkg:generic/dnsmasq@2.90-r4")
        );
    }

    #[test]
    fn dpkg_and_apk_get_their_own_purl_types() {
        let r = root();
        put(
            &r,
            "var/lib/dpkg/status",
            b"Package: openssl\nStatus: install ok installed\nVersion: 3.0.15-1~deb12u1\n",
        );
        assert_eq!(
            packages(&r, "debian")[0].purl,
            "pkg:deb/debian/openssl@3.0.15-1~deb12u1"
        );
        let r = root();
        put(
            &r,
            "lib/apk/db/installed",
            b"C:Q1abc\nP:musl\nV:1.2.5-r0\n\nP:curl\nV:8.11.1-r0\n",
        );
        let p = packages(&r, "alpine");
        assert_eq!(p[1].purl, "pkg:apk/alpine/curl@8.11.1-r0");
    }

    #[test]
    fn versions_are_read_from_binaries_never_run() {
        let r = root();
        put(
            &r,
            "usr/lib/libcrypto.so.3",
            &elf(b"xx\0OpenSSL 3.5.6 7 Apr 2026\0yy"),
        );
        put(&r, "bin/busybox", &elf(b"\0BusyBox v1.36.1 (2026-10-05)\0"));
        put(
            &r,
            "usr/sbin/dropbear",
            &elf(b"SSH-2.0-dropbear_2022.83\r\n"),
        );
        // Not an executable: skipped even with a marker in it.
        put(&r, "usr/lib/notes.txt", b"OpenSSL 9.9.9");
        let inv = scan(&r, true);
        let bins: Vec<_> = inv
            .components
            .iter()
            .filter(|c| c.kind == "binary")
            .map(|c| (c.name.as_str(), c.version.as_str(), c.source.as_str()))
            .collect();
        assert!(
            bins.contains(&("openssl", "3.5.6", "/usr/lib/libcrypto.so.3")),
            "{bins:?}"
        );
        assert!(bins.contains(&("busybox", "1.36.1", "/bin/busybox")));
        assert!(bins.contains(&("dropbear", "2022.83", "/usr/sbin/dropbear")));
        assert!(!bins.iter().any(|b| b.1 == "9.9.9"));
    }

    #[test]
    fn a_package_is_not_reported_again_from_a_binary() {
        let r = root();
        put(
            &r,
            "usr/lib/opkg/status",
            b"Package: busybox\nVersion: 1.36.1-r2\nStatus: install ok installed\n",
        );
        put(&r, "bin/busybox", &elf(b"BusyBox v1.36.1"));
        let inv = scan(&r, true);
        assert_eq!(
            inv.components
                .iter()
                .filter(|c| c.name == "busybox")
                .count(),
            1
        );
        assert_eq!(
            inv.components
                .iter()
                .find(|c| c.name == "busybox")
                .unwrap()
                .source,
            "opkg"
        );
        // A different version from the package's is reported: a static copy.
        put(&r, "usr/bin/tool", &elf(b"BusyBox v1.30.1"));
        let inv = scan(&r, true);
        assert_eq!(
            inv.components
                .iter()
                .filter(|c| c.name == "busybox")
                .count(),
            2
        );
    }

    #[test]
    fn a_changed_executable_changes_the_digest() {
        let r = root();
        put(&r, "usr/sbin/dropbear", &elf(b"SSH-2.0-dropbear_2022.83"));
        put(&r, "bin/busybox", &elf(b"BusyBox v1.36.1"));
        let a = scan(&r, true);
        assert_eq!(a.executable_count, 2);
        assert_eq!(scan(&r, true).executable_digest, a.executable_digest);
        // Same version string, different bytes: a replaced program.
        put(
            &r,
            "usr/sbin/dropbear",
            &elf(b"SSH-2.0-dropbear_2022.83 patched"),
        );
        let b = scan(&r, true);
        assert_ne!(b.executable_digest, a.executable_digest);
        let d = b.components.iter().find(|c| c.name == "dropbear").unwrap();
        assert_eq!(d.sha256.len(), 64);
    }

    #[test]
    fn a_requirement_on_openssl_is_not_a_copy_of_it() {
        let r = root();
        put(
            &r,
            "usr/lib/libsyslog.so",
            &elf(b"needs OpenSSL 3.2 or newer"),
        );
        put(
            &r,
            "usr/lib/libcrypto.so.3",
            &elf(b"OpenSSL 3.0.21 19 Aug 2025"),
        );
        let inv = scan(&r, true);
        let v: Vec<_> = inv
            .components
            .iter()
            .filter(|c| c.name == "openssl")
            .map(|c| c.version.as_str())
            .collect();
        assert_eq!(v, ["3.0.21"]);
    }

    #[test]
    fn each_distinct_version_is_reported_once() {
        let r = root();
        put(&r, "usr/bin/agent", &elf(b"OpenSSL 3.0.5 5 Jul 2022"));
        put(
            &r,
            "usr/lib/libcrypto.so.3",
            &elf(b"OpenSSL 3.0.15 3 Sep 2024"),
        );
        put(
            &r,
            "usr/lib/libssl.so.3",
            &elf(b"OpenSSL 3.0.15 3 Sep 2024"),
        );
        let inv = scan(&r, true);
        let v: Vec<_> = inv
            .components
            .iter()
            .filter(|c| c.name == "openssl")
            .map(|c| (c.version.as_str(), c.source.as_str()))
            .collect();
        assert_eq!(
            v,
            [
                ("3.0.5", "/usr/bin/agent"),
                ("3.0.15", "/usr/lib/libcrypto.so.3")
            ]
        );
    }

    #[test]
    fn a_marker_split_across_reads_is_still_found() {
        let r = root();
        let mut body = vec![b'.'; 64 * 1024 - 5];
        body.extend_from_slice(b"OpenSSL 1.1.1w  11 Sep 2023");
        put(&r, "lib/libssl.so", &elf(&body));
        assert_eq!(
            markers_in(&r.join("lib/libssl.so")).0,
            [("openssl", "1.1.1w".to_string())]
        );
    }

    #[test]
    fn os_and_firmware_come_from_the_release_files() {
        let r = root();
        put(&r, "etc/os-release", b"NAME=\"OpenWrt\"\nID=\"openwrt\"\nPRETTY_NAME=\"OpenWrt 24.10.8\"\nVERSION_ID=\"24.10.8\"\n");
        put(
            &r,
            "etc/openwrt_release",
            b"DISTRIB_REVISION='r29233-443ec4032a'\n",
        );
        let inv = scan(&r, true);
        assert_eq!(
            (inv.os.as_str(), inv.build.as_str()),
            ("OpenWrt 24.10.8", "r29233-443ec4032a")
        );
    }

    #[test]
    fn without_a_host_filesystem_only_the_kernel_is_known() {
        let inv = scan(Path::new("/nonexistent"), false);
        assert!(!inv.host);
        assert!(inv.components.iter().all(|c| c.kind == "kernel"));
    }

    #[test]
    fn versions_need_a_digit_and_a_dot() {
        assert_eq!(version_at(b"2.90 more"), Some("2.90".into()));
        assert_eq!(version_at(b"3 "), None);
        assert_eq!(version_at(b"v1.2"), None);
        assert_eq!(version_at(b"1.1.1w\0"), Some("1.1.1w".into()));
    }
}
