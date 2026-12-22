# Changelog

## [0.4.1](https://github.com/cpecontainers/app-sample-inventory/compare/v0.4.0...v0.4.1) (2026-12-22)


### Fixed

* stop when the gateway stops the app, on every runtime ([#13](https://github.com/cpecontainers/app-sample-inventory/issues/13)) ([abf643b](https://github.com/cpecontainers/app-sample-inventory/commit/abf643b76292947dc78643cbebee2b4d37de5ae5))

## [0.4.0](https://github.com/cpecontainers/app-sample-inventory/compare/v0.3.1...v0.4.0) (2026-12-16)


### Added

* a linux/mips64 build, for big-endian Octeon gateways ([#11](https://github.com/cpecontainers/app-sample-inventory/issues/11)) ([df7dda5](https://github.com/cpecontainers/app-sample-inventory/commit/df7dda5e7a767b297cc0785db61a97caae79c7b7))

## [0.3.1](https://github.com/cpecontainers/app-sample-inventory/compare/v0.3.0...v0.3.1) (2026-12-14)


### Fixed

* a program's requirement on OpenSSL is not listed as a copy of it ([#8](https://github.com/cpecontainers/app-sample-inventory/issues/8)) ([c6b10c7](https://github.com/cpecontainers/app-sample-inventory/commit/c6b10c70fc16969ad71cbc24bc9ffab8b7f1b369))

## [0.3.0](https://github.com/cpecontainers/app-sample-inventory/compare/v0.2.0...v0.3.0) (2026-12-14)


### Added

* Build beside Firmware, so the exact revision is not lost ([#6](https://github.com/cpecontainers/app-sample-inventory/issues/6)) ([b269385](https://github.com/cpecontainers/app-sample-inventory/commit/b2693858aa3afdb45fcac728f23aadac6b98abf2))

## [0.2.0](https://github.com/cpecontainers/app-sample-inventory/compare/v0.1.0...v0.2.0) (2026-12-14)


### Added

* a digest of every executable, so a gateway that changed stands out from its peers ([#5](https://github.com/cpecontainers/app-sample-inventory/issues/5)) ([5c16862](https://github.com/cpecontainers/app-sample-inventory/commit/5c16862177fe4a8919e8ec1d211246388df7268a))


### Fixed

* each distinct version of a component, the firmware's own version, and no page cache left behind ([#3](https://github.com/cpecontainers/app-sample-inventory/issues/3)) ([29b7db1](https://github.com/cpecontainers/app-sample-inventory/commit/29b7db17dd2a0c6e6df72c6a6f4c04cfd63332e3))

## 0.1.0 (2026-12-14)


### Added

* list what is installed on a gateway, as a TR-181 object sent as Bulk Data ([#1](https://github.com/cpecontainers/app-sample-inventory/issues/1)) ([441cfda](https://github.com/cpecontainers/app-sample-inventory/commit/441cfda4cf6bf83cfcf4fec0e5bfc04530e4a4f4))
