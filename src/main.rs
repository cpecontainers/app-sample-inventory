//! What is installed on a gateway: its kernel, OS, firmware, packages and
//! the versions inside its binaries, as one TR-181 object.
//!
//! The app reads the gateway's root filesystem, mounted read-only into its
//! container, and the kernel it shares. It runs nothing it finds. The
//! inventory is published as a USP Service and sent as a TR-181 HTTP Bulk
//! Data report (JSON, NameValuePair) to a collector, at start and then
//! once a day: what is installed changes with a firmware update, not by
//! the minute. Matching against vulnerability records happens where the
//! report is received, so the gateway carries no vulnerability database.

mod report;
mod scan;
mod sha256;

use scan::Inventory;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use usp::service::{Model, Param, Schema, Table};

const ROOT: &str = "Device.X_CPECONTAINERS-IO_Inventory.";

const fn param(name: &'static str, ty: u8) -> Param {
    Param {
        name,
        ty,
        writable: false,
    }
}

static SCHEMA: Schema = Schema {
    endpoint: "os::inventory",
    root: ROOT,
    data_model_uri: "urn:cpecontainers-io:inventory-1-0-0",
    params: &[
        param("Status", usp::STRING),
        param("Kernel", usp::STRING),
        param("OS", usp::STRING),
        param("Firmware", usp::STRING),
        param("Build", usp::STRING),
        param("ScannedAt", usp::DATE_TIME),
        param("ExecutableDigest", usp::STRING),
        param("ExecutableCount", usp::UNSIGNED_INT),
    ],
    events: &[],
    tables: &[Table {
        name: "Component",
        key: "ID",
        params: &[
            param("ID", usp::UNSIGNED_INT),
            param("Type", usp::STRING),
            param("Name", usp::STRING),
            param("Version", usp::STRING),
            param("Source", usp::STRING),
            param("PURL", usp::STRING),
            param("SHA256", usp::STRING),
        ],
    }],
};

#[derive(Default)]
struct Shared {
    inventory: Inventory,
    scanned_at: u64,
}

fn status(inv: &Inventory) -> &'static str {
    if inv.host {
        "Complete"
    } else {
        "KernelOnly"
    }
}

/// RFC 3339 in UTC from seconds since the epoch.
fn date_time(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    let t = secs % 86_400;
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        t / 3600,
        t / 60 % 60,
        t % 60
    )
}

/// Every parameter, relative to ROOT, with the components numbered from 1
/// in the order they were found.
fn params(inv: &Inventory, scanned_at: u64) -> Vec<(String, String)> {
    let mut out = vec![
        ("Status".to_string(), status(inv).to_string()),
        ("Kernel".to_string(), inv.kernel.clone()),
        ("OS".to_string(), inv.os.clone()),
        ("Firmware".to_string(), inv.firmware.clone()),
        ("Build".to_string(), inv.build.clone()),
        ("ScannedAt".to_string(), date_time(scanned_at)),
        (
            "ExecutableDigest".to_string(),
            inv.executable_digest.clone(),
        ),
        (
            "ExecutableCount".to_string(),
            inv.executable_count.to_string(),
        ),
        (
            "ComponentNumberOfEntries".to_string(),
            inv.components.len().to_string(),
        ),
    ];
    for (i, c) in inv.components.iter().enumerate() {
        let n = i + 1;
        for (k, v) in [
            ("Type", c.kind),
            ("Name", &c.name),
            ("Version", &c.version),
            ("Source", &c.source),
            ("PURL", &c.purl),
            ("SHA256", &c.sha256),
        ] {
            out.push((format!("Component.{n}.{k}"), v.to_string()));
        }
    }
    // Unknown values are left out, as the Bulk Data encoding allows.
    out.retain(|(_, v)| !v.is_empty());
    out
}

fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A TR-181 HTTP Bulk Data JSON document with one report, NameValuePair
/// encoding.
fn bulk_data(inv: &Inventory, scanned_at: u64) -> String {
    let mut body = format!("{{\"Report\":[{{\"CollectionTime\":{scanned_at}");
    for (k, v) in params(inv, scanned_at) {
        body.push(',');
        body.push_str(&json_string(&format!("{ROOT}{k}")));
        body.push(':');
        // Counts are numbers in the encoding; everything else is text.
        if k.ends_with("NumberOfEntries") || k == "ExecutableCount" {
            body.push_str(&v);
        } else {
            body.push_str(&json_string(&v));
        }
    }
    body.push_str("}]}");
    body
}

impl Model for Shared {
    fn values(&self) -> Vec<(&'static str, String)> {
        let inv = &self.inventory;
        let mut v = vec![
            ("Status", status(inv).to_string()),
            ("Kernel", inv.kernel.clone()),
            ("OS", inv.os.clone()),
            ("Firmware", inv.firmware.clone()),
            ("Build", inv.build.clone()),
            ("ExecutableDigest", inv.executable_digest.clone()),
            ("ExecutableCount", inv.executable_count.to_string()),
        ];
        if self.scanned_at > 0 {
            v.push(("ScannedAt", date_time(self.scanned_at)));
        }
        v
    }

    fn set(&mut self, settings: &[(String, String)]) -> Result<(), (String, String)> {
        match settings.first() {
            Some((name, _)) => Err((name.clone(), "parameter is not writable".into())),
            None => Ok(()),
        }
    }

    fn rows(&self, table: &str) -> Vec<(u32, Vec<(&'static str, String)>)> {
        if table != "Component" {
            return Vec::new();
        }
        self.inventory
            .components
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let n = i as u32 + 1;
                (
                    n,
                    vec![
                        ("ID", n.to_string()),
                        ("Type", c.kind.to_string()),
                        ("Name", c.name.clone()),
                        ("Version", c.version.clone()),
                        ("Source", c.source.clone()),
                        ("PURL", c.purl.clone()),
                        ("SHA256", c.sha256.clone()),
                    ],
                )
            })
            .collect()
    }
}

/// The firmware's own version from its data model, for firmware that keeps
/// no release file. The Broker's socket for clients is optional.
fn firmware_from_data_model(socket: Option<&str>) -> Option<String> {
    let mut c =
        usp::client::Client::connect(socket, "os::inventory-client", Duration::from_secs(5))
            .ok()?;
    c.get(&["Device.DeviceInfo.SoftwareVersion"])
        .ok()?
        .into_iter()
        .flat_map(|f| f.params)
        .map(|(_, v)| v)
        .find(|v| !v.is_empty())
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn main() {
    // The app is its container's first process, which gets no stop
    // signal unless it asks: without this a stop waits for the kill.
    usp::stop::exit_on_signal();
    let env = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
    let once = std::env::args().any(|a| a == "--once");
    let root = env("INVENTORY_HOST_ROOT").unwrap_or_else(|| "/host".into());
    let interval = env("INVENTORY_INTERVAL_SECONDS")
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|s| *s >= 60)
        .unwrap_or(86_400);
    let collector = match env("INVENTORY_REPORT_URL").map(|u| report::Url::parse(&u)) {
        Some(Ok(url)) => Some(url),
        Some(Err(e)) => {
            eprintln!("inventory: INVENTORY_REPORT_URL: {e}");
            std::process::exit(2);
        }
        None => None,
    };
    let token = env("INVENTORY_REPORT_TOKEN");
    let client_socket = env("INVENTORY_CLIENT_SOCKET");

    let shared = Arc::new(Mutex::new(Shared::default()));
    let _service = (!once)
        .then(|| usp::service::start(&SCHEMA, shared.clone(), env("INVENTORY_SERVICE_SOCKET")));

    loop {
        // A root with nothing of the gateway in it is the container's own:
        // inventorying that would describe the app, not the gateway.
        let root_path = Path::new(&root);
        let host = root_path.join("etc").is_dir() || root_path.join("usr").is_dir();
        let mut inv = scan::scan(root_path, host);
        // The firmware's version as its data model gives it, which is
        // what an ACS knows it by; without the Broker, the release file's
        // build. Build keeps the release file's, which on OpenWrt and
        // prplOS names the exact revision.
        inv.firmware =
            firmware_from_data_model(client_socket.as_deref()).unwrap_or_else(|| inv.build.clone());
        let at = now();
        let body = bulk_data(&inv, at);
        println!(
            r#"{{"app":"inventory","version":"{}","event":"scan","status":"{}","components":{}}}"#,
            env!("CARGO_PKG_VERSION"),
            status(&inv),
            inv.components.len()
        );
        if once {
            println!("{body}");
            return;
        }
        if let Some(url) = &collector {
            if let Err(e) = report::post(url, &body, token.as_deref(), Duration::from_secs(30)) {
                eprintln!("inventory: report not sent: {e}");
            }
        }
        {
            let mut sh = shared.lock().unwrap();
            sh.inventory = inv;
            sh.scanned_at = at;
        }
        std::thread::sleep(Duration::from_secs(interval));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use scan::Component;

    fn inv() -> Inventory {
        Inventory {
            os: "OpenWrt 24.10.8".into(),
            firmware: "24.10.8".into(),
            build: "r29233-443ec4032a".into(),
            kernel: "6.6.144".into(),
            host: true,
            components: vec![Component {
                kind: "package",
                name: "dnsmasq".into(),
                version: "2.90-r4".into(),
                source: "opkg".into(),
                purl: "pkg:generic/dnsmasq@2.90-r4".into(),
                sha256: String::new(),
            }],
            executable_digest: "ab".into(),
            executable_count: 3,
        }
    }

    #[test]
    fn bulk_data_names_every_parameter_in_full() {
        let body = bulk_data(&inv(), 1_797_206_400);
        assert!(body.starts_with(r#"{"Report":[{"CollectionTime":1797206400,"#));
        assert!(
            body.contains(r#""Device.X_CPECONTAINERS-IO_Inventory.Component.1.Name":"dnsmasq""#)
        );
        assert!(
            body.contains(r#""Device.X_CPECONTAINERS-IO_Inventory.ComponentNumberOfEntries":1"#)
        );
        assert!(body
            .contains(r#""Device.X_CPECONTAINERS-IO_Inventory.ScannedAt":"2026-12-14T00:00:00Z""#));
        assert!(body.ends_with("}]}"));
    }

    #[test]
    fn unknown_values_are_left_out() {
        let mut i = inv();
        i.os.clear();
        assert!(!bulk_data(&i, 0).contains("Inventory.OS"));
    }

    #[test]
    fn strings_are_escaped() {
        assert_eq!(json_string("a\"b\\c\n"), r#""a\"b\\c\u000a""#);
    }

    #[test]
    fn the_object_serves_its_table() {
        let s = Shared {
            inventory: inv(),
            scanned_at: 1,
        };
        let rows = s.rows("Component");
        assert_eq!(rows[0].0, 1);
        assert!(rows[0]
            .1
            .contains(&("PURL", "pkg:generic/dnsmasq@2.90-r4".into())));
        assert!(s.values().contains(&("Status", "Complete".into())));
    }
}
