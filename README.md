# app-sample-inventory

A sample app from [cpecontainers](https://github.com/cpecontainers): what
is installed on a gateway. It lists the kernel, the OS, the firmware build,
every package the firmware's package database knows, and the versions of
common components found inside its executables and libraries, and
publishes them as one TR-181 object.

An ACS matches a gateway's firmware version against vulnerability records
filed for the gateway product. Most of what is exploitable on a gateway is
filed against what is inside it instead: the kernel, BusyBox, OpenSSL,
dnsmasq, dropbear, hostapd, curl. This app says which of those, at which
versions, a firmware build carries, so they can be matched where the
report is received. The gateway carries no vulnerability database.

It is a sample, and it is a check from the outside, not a substitute for
the vendor's own work. The vendor that builds a firmware is the one that
knows what is in it: it should keep a software bill of materials for every
build, follow the vulnerabilities filed against each package in its stack,
and ship fixed builds, and in the EU the Cyber Resilience Act makes that a
manufacturer's duty. What this app finds is a reason to ask the vendor, and
evidence for the ISP while it does.

It is built from the
[cpecontainers app template](https://github.com/cpecontainers/app-template),
on the [usp](https://github.com/cpecontainers/usp) library.

## What it reads

| Source | What it gives | Type |
|---|---|---|
| The kernel the container shares | The kernel release | `kernel` |
| `/etc/os-release`, `/etc/openwrt_release` | OS name, the build | |
| opkg (`/usr/lib/opkg/status`, `/var/lib/opkg/status`), dpkg, apk | Every installed package and its version | `package` |
| Executables and libraries under `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, `/lib`, `/usr/lib` | Versions of OpenSSL, BusyBox, dropbear, dnsmasq, curl, hostapd, wpa_supplicant, Mbed TLS, lighttpd, OpenVPN and zlib, from the version string each prints | `binary` |
| `Device.DeviceInfo.SoftwareVersion` over USP | The firmware version, when the Broker's socket for clients is there | |

Files are read, never run, and only ELF files are searched for version
strings, in pieces, so a large library is never held whole in memory, and
each is dropped from the page cache once read. Each distinct version of a
component is listed once, so a copy linked statically into one program
shows beside the shared library. A component found in a binary is not
listed again when a package of the same name and version is: the package
database is the firmer source. A package under
another name, such as `libopenssl3`, does not hide the binary's entry,
since vulnerability records are filed against the upstream project.

The gateway's root filesystem is read where it is mounted into the
container, read-only, at `/host`. Without it only the kernel is known,
and `Status` says `KernelOnly`.

## The object

`Device.X_CPECONTAINERS-IO_Inventory.`

| Parameter | |
|---|---|
| `Status` | `Complete`, or `KernelOnly` without the host filesystem |
| `Kernel`, `OS` | As found |
| `Firmware` | The firmware version from the data model, what an ACS knows it by; without the Broker, the same as `Build` |
| `Build` | The build as the release files name it: OpenWrt's and prplOS's revision, or os-release's `BUILD_ID` or `VERSION_ID` |
| `ScannedAt` | When the inventory was taken |
| `ExecutableDigest` | SHA-256 of one line per executable and library read, `PATH SHA256`, in a fixed order |
| `ExecutableCount` | How many executables and libraries were read |
| `Component.{i}.Type` | `kernel`, `package` or `binary` |
| `Component.{i}.Name`, `.Version` | As the source names them |
| `Component.{i}.Source` | How it was found: `uname`, `opkg`, `dpkg`, `apk`, or the file a version string was read from |
| `Component.{i}.SHA256` | For a `binary` entry, the SHA-256 of the file it was read from |
| `Component.{i}.PURL` | A package URL: `pkg:deb/` and `pkg:apk/` with the OS's ID where the package database says, `pkg:generic/` otherwise |

## Spotting a gateway that changed

Every gateway on one firmware build should report the same components
and the same `ExecutableDigest`. Where the reports are received, compare
each gateway with its peers on the same build: an extra or missing
package, a different version, or a digest no peer shares means something
on that gateway changed after it left the factory. The digest catches a
replaced program whose version string was left as it was. Seeing it needs
nothing from the vendor: the fleet is its own baseline.

What a difference means is for the ISP to decide. It may be an update the
ISP pushed to some gateways and not others, a subscriber's own change on
firmware that allows one, a gateway left behind by a campaign, or someone
who should not have been there. A match proves nothing: whoever controls a
gateway as root can also hide from this app. A mismatch is a reason to
look.

## The report

At start and then once a day, a TR-181 HTTP Bulk Data report, JSON in the
NameValuePair encoding, with every parameter named in full:

```json
{"Report":[{"CollectionTime":1797268294,
  "Device.X_CPECONTAINERS-IO_Inventory.Status":"Complete",
  "Device.X_CPECONTAINERS-IO_Inventory.Kernel":"6.6.144",
  "Device.X_CPECONTAINERS-IO_Inventory.ComponentNumberOfEntries":212,
  "Device.X_CPECONTAINERS-IO_Inventory.Component.2.Name":"dnsmasq",
  "Device.X_CPECONTAINERS-IO_Inventory.Component.2.Version":"2.90-r4",
  "Device.X_CPECONTAINERS-IO_Inventory.Component.2.PURL":"pkg:generic/dnsmasq@2.90-r4"}]}
```

`inventory --once` prints the same report to stdout and exits.

## Seen working

Release 0.3.1, installed through each firmware's own software module
management, in [cpe-labs](https://github.com/ispx-limited/cpe-labs),
emulated. The records are in `compatibility.yaml`.

| Firmware | Grant of `/` | Found | Resident |
|---|---|---|---|
| prplOS 5.2.1 | HostObject `type=mount,rbind,ro` (a plain `bind,ro` of `/` is refused) | 722 components: 716 opkg packages, the kernel, an OpenSSL linked into `obuspa` | 1.1 MB |
| RDK-B 2026Q1 | Read-only recursive bind in the bundle | No package database: the kernel and 8 components from binaries, among them dropbear 2020.81, curl 7.82.0, Mbed TLS 2.16.3 and zlib 1.2.11 | 0.5 MB |
| OpenWrt 24.10.8 (swmodd) | None possible | The kernel only, `Status` `KernelOnly` | 0.5 MB |

On prplOS, three gateways of one build reported the same
`ExecutableDigest` over 480 files. Adding a program to one, or appending
a byte to its `curl` without touching its version string, gave it a digest
no peer shared.

## Settings

| Variable | Sets | Default |
|---|---|---|
| `INVENTORY_HOST_ROOT` | Where the gateway's root filesystem is mounted | `/host` |
| `INVENTORY_REPORT_URL` | `http://` URL the report is posted to | none |
| `INVENTORY_REPORT_TOKEN` | Sent as `Authorization: Bearer` | none |
| `INVENTORY_INTERVAL_SECONDS` | Time between inventories, 60 at least | 86400 |
| `INVENTORY_CLIENT_SOCKET` | The Broker's socket for clients | `/var/run/usp/broker_agent_path`, then `/run/usp/broker_agent_path` |
| `INVENTORY_SERVICE_SOCKET` | The Broker's socket for Services | `/var/run/usp/broker_controller_path`, then `/run/usp/broker_controller_path` |

## Limitations

- **A firmware without a package database** is known only by its kernel
  and the components the app recognises in its binaries.
- **A version string is a strong guess, not a fact.** `Source` names the
  file, so a reader can check it.
- **Backported fixes are invisible.** A vendor that patches OpenSSL
  without changing its version string still reports the old version, and
  a match against it is a candidate to check, not a finding.
- **The host filesystem is a broad grant.** Read-only, but it is the whole
  gateway. A gateway vendor or ISP may reasonably refuse it.
- **Plain HTTP for the report**, as the template: TLS would add about a
  megabyte. Send it to a collector on the ISP's side.
