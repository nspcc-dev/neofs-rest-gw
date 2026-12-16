# Changelog

This document outlines major changes between releases.

## [Unreleased]

### Added

### Fixed

### Changed
- GW now supports EC part objects with fields instead of attributes (#468)

### Removed

### Updated
- github.com/nspcc-dev/neofs-sdk-go github.com/nspcc-dev/neofs-sdk-go v1.0.0-rc.25.0.20261210073923-da5df015ce38 => v1.0.0-rc.25.0.20261217122824-4ae44c10eb76 (#468)

### Upgrading from 0.22.0

## [0.22.0] - 2026-12-10

### Added
- Documentation for flexible CBF and `SELECT *` in container placement policies (#454)
- Documentation for `MINPARTS` of EC rules in container placement policies (#453)

### Fixed
- 500/504 status instead of 400 for object upload with payload shorter than Content-Length (#445)
- 500 status instead of 400 for container creation with unparsable placement policy (#454)
- amd64 binary in the `linux/arm64` Docker image and in `make` builds on Linux arm64 hosts (#460)

### Changed
- API requests are validated against the OpenAPI spec (#456)
- `containerId` in the eACL body is optional and deprecated, it is taken from the path (#459)

### Removed
- `BUILD_OS` and `BUILD_ARCH` Makefile variables, use `GOOS` and `GOARCH` (#460)

### Updated
- go.opentelemetry.io/otel/trace from 1.45.0 to 1.47.0 (#448)
- github.com/nspcc-dev/neofs-sdk-go v1.0.0-rc.24 => v1.0.0-rc.25.0.20261210073923-da5df015ce38 (#457, #464)
- github.com/getkin/kin-openapi v0.149.0 => v0.153.0 (#457)
- github.com/labstack/echo/v4 v4.16.3 => v4.16.6 (#449, #457)
- github.com/moby/moby/api v1.56.1 => v1.57.0 (#457)
- github.com/nspcc-dev/neo-go v0.123.0 => v0.124.0 (#457)
- github.com/oapi-codegen/echo-middleware v1.1.0 => v1.2.1 (#457)
- github.com/oapi-codegen/runtime v1.7.0 => v1.9.1 (#457)
- github.com/prometheus/client_golang v1.24.1 => v1.25.0 (#457)
- github.com/spf13/pflag v1.0.10 => v1.1.0 (#457)
- golang.org/x/term v0.46.0 => v0.48.0 (#457)
- github.com/testcontainers/testcontainers-go v0.44.0 => v0.45.0 (#457)

### Upgrading from 0.21.0
This gateway requires NeoFS node 0.59.0.

## [0.21.0] - 2026-10-30

### Added
- `X-Expiration-Timestamp` header in object GET/HEAD (#442)

### Changed
- GW now specifies payload length of uploaded objects if known (#443)
- Time-based headers are used for object expiration instead of the __NEOFS__EXPIRATION_EPOCH attribute (#442)

### Removed
- `__NEOFS__EXPIRATION_EPOCH` attribute support in object upload (#442)

### Updated
- NeoFS SDK to v1.0.0-rc.24 (#442)

### Upgrading from 0.20.0
Object upload with `__NEOFS__EXPIRATION_EPOCH` attribute is rejected with 400 status now,
use `X-Neofs-Expiration-*` headers to set object expiration time instead.

## [0.20.0] - 2026-10-09

### Added
- `revision` field in `ContainerInfo` (#439)

### Fixed
- Fresh v2 session tokens rejected because of the clock skew (#428)
- Empty records returned instead of skipping GETRANGEHASH ones in container EACL (#431)

### Changed
- Object upload with non-numeric `__NEOFS__EXPIRATION_EPOCH` attribute is rejected with 400 status (#435)

### Removed
- RANGE EACL operation support (#434)

### Updated
- github.com/getkin/kin-openapi v0.144.0 => v0.149.0 (#427)
- github.com/moby/moby/api v1.55.0 => v1.56.1 (#427, #438)
- github.com/oapi-codegen/echo-middleware v1.0.2 => v1.1.0 (#427)
- github.com/spf13/viper v1.18.2 => v1.21.0 (#427)
- google.golang.org/grpc dependency from 1.83.1 to 1.83.2 (#429)
- github.com/nspcc-dev/neofs-sdk-go v1.0.0-rc.22 => v1.0.0-rc.23 (#435)
- github.com/labstack/echo/v4 v4.15.4 => v4.16.0 (#438)
- golang.org/x/term v0.45.0 => v0.46.0 (#438)

## [0.19.1] - 2026-09-01

### Fixed
- Ignore GETRANGEHASH in existing EACL rules (#422)

### Changed
- Go 1.26+ is required to build now (#358)

### Updated
- github.com/testcontainers/testcontainers-go v0.40.0 => v0.44.0 (#358)
- go.uber.org/zap v1.27.1 => v1.28.0 (#358)
- github.com/oapi-codegen/runtime v1.4.2 => v1.7.0 (#358)
- github.com/labstack/echo/v4 v4.15.1 => v4.15.4 (#358)
- NeoFS SDK to RC22 (#424)
- NeoGo dependency to 0.123.0 (#424)

## [0.19.0] - 2026-08-18

### Added
- EACL passing along in container creation (#393)

### Changed
- Optimized object write buffering (#410)
- Ranged GET uses HTTP-alike NeoFS ranges (#409)
- Improve Content-Disposition for non-ASCII FileName (#406)

### Removed
- Deprecated `/v1/auth` and `/v1/auth/bearer` APIs (#403)

### Updated
- golang.org/x/crypto dependency from 0.51.0 to 0.52.0 (#405)
- google.golang.org/grpc dependency from 1.79.3 to 1.82.1 (#407)
- github.com/getkin/kin-openapi dependency from 0.140.0 to 0.144.0 (#408)
- github.com/nspcc-dev/neofs-sdk-go dependency to `v1.0.0-rc.21` (#410)
- github.com/nspcc-dev/neo-go dependency to `v0.122.0` (#410)

### Upgrading from 0.18.0
Deprecated `/v1/auth` and `/v1/auth/bearer` endpoints have been removed.
Use `/v2/auth/bearer` and `/v2/auth/bearer/complete` instead, see
[docs/migration-to-auth-v2.md](./docs/migration-to-auth-v2.md).

`auth_duration` and `form_binary_bearer_duration` Prometheus metrics are
dropped along with these endpoints.

## [0.18.0] - 2026-07-03

### Added
- X-Object-Type header for objects (#390)
- Origin token support in /v2/auth/session/complete (#382)
- `X-Attributes-Base64` header carrying a base64-encoded JSON attribute map to support non-ASCII attribute values, both on upload and in download/head responses (#378, #400)

### Changed
- Improved GET performance (#384, #399)
- The `X-Attributes` header keeps its plain-JSON meaning for backward compatibility and is omitted from download/head responses when any attribute key or value is non-ASCII (use `X-Attributes-Base64` in that case) (#378, #400)
- SHA256 check is skipped during object GET (#399)
- `key` and `signature` in /v2/auth/bearer/complete and /v2/auth/session/complete now uniformly accept both hex and Base64 encoding (decoded as hex first, then Base64) (#388)

### Removed
- RANGEHASH support (#391)

### Updated
- github.com/nspcc-dev/neofs-sdk-go dependency to `v1.0.0-rc.20+` (#384, #391, #399)
- github.com/nspcc-dev/neo-go dependency to `v0.120.0` (#391)
- github.com/getkin/kin-openapi dependency to `v0.140.0` (#396)
- golang.org/x/net dependency to 0.55.0 (#398)

## [0.17.1] - 2026-04-20

### Fixed
- Failure to start when initial network info request fails (#380)
- Incorrect exit code on TERM (#379)

### Changed
- V2 session tokens are validated at the REST gateway level now in auth APIs, returning errors faster (#381)

## [0.17.0] - 2026-03-30

### Added
- Container attribute management API (#360)
- Session v2 token validation (#368)

### Fixed
- Panic on invalid HTTP bearer token (#363)
- Missing session token validation (#372)

### Changed
- Go 1.25+ is required to build now (#322)

### Removed
- Deprecated search and container put APIs (#332)
- `pool.container-ops-poll-interval` option (#361)
- `pool.container-ops-timeoutl` option (#361)

### Updated
- NeoFS SDK dependency to RC18 (#360, #369, #372, #373)
- github.com/nspcc-dev/neo-go dependency from v0.116.0 to v0.118.0 (#365, #372)
- go.uber.org/zap dependency from v1.27.0 to v1.27.1 (#365)
- github.com/oapi-codegen/runtime dependency from v1.1.1 to v1.1.2 (#365)
- github.com/labstack/echo/v4 dependency from v4.13.4 to v4.15.0 (#365)
- github.com/getkin/kin-openapi dependency from v0.131.0 to v0.133.0 (#365)
- google.golang.org/grpc dependency from 1.75.1 to 1.79.3 (#371)

### Upgrading from 0.16.0
Drop `pool.container-ops-poll-interval` and `pool.container-ops-timeoutl`
options.

## [0.16.0] - 2026-02-11

### Added
- Session token v2 support with new auth/token model (#341, #344, #351, #353, #355)
- Gateway metadata (#341)
- Support for numeric EACL filters (#347)
- Support for account-based EACL targets (#350)

### Fixed
- Excessive CORS headers pushed to users via OPTIONS (#354)

### Removed
- Support for session token v1 in container operations (#351)
- Redundant KEYS role for EACL targets (#350)
- Unused data types (#354)

### Updated
- NeoFS SDK dependency to RC17 (#339, #341, #351)

### Upgrading from 0.15.1
Applications using REST gateway for container operations must migrate to the new
authentication scheme immediately, this version in incompatible with container
operation tokens used by 0.15.1. Migration to new tokens for object operations is
also recommended since old authentication scheme is deprecated and eventually
will be deleted. See [docs/migration-to-auth-v2.md](./docs/migration-to-auth-v2.md)
for migration details.

## [0.15.1] - 2025-11-21

### Updated
- NeoGo dependency to 0.114.0 (#334)
- NeoFS SDK dependency to RC16+ fixing Incomplete status processing (#334)
- golang.org/x/crypto dependency from 0.42.0 to 0.45.0 (#335)

## [0.15.0] - 2025-11-13

### Added
- Incomplete flag to `/v2/objects/{cid}/search` operation (#329)

### Fixed
- "Incomplete" code handling for implicit searches (#331)

### Removed
- Deprecated `/v1/objects`, `/v1/objects/{containerId}/{objectId}`, `/v1/get/{containerId}/{objectId}`, `/v1/upload/{containerId}` and `/v1/get_by_attribute/{containerId}/{attrKey}/{attrVal}` APIs (#330)

### Upgrading from 0.14.2
Please refer to migration guides for [new upload](./docs/migration-new-upload.md)
and [HTTP](./docs/migration-from-http.md) in case your application still uses
any of the removed APIs.

## [0.14.2] - 2025-10-15

### Fixed
- Support for ROOT and PHY filters (#326)

### Changed
- Go 1.24+ is required to build now (#266)

### Updated
- github.com/nspcc-dev/neo-go v0.111.0 => v0.113.0 (#266, #325)
- github.com/spf13/pflag v1.0.5 => v1.0.10 (#266)
- github.com/stretchr/testify v1.10.0 => v1.11.1 (#266)
- NeoFS SDK to RC15 (#325)

## [0.14.1] - 2025-08-12

### Fixed
- Panic in auth requests without X-Bearer-For-All-Users parameter (#320)

### Updated
- NeoFS SDK to RC14 version (#319)
- github.com/nspcc-dev/neo-go v0.108.1 => v0.111.0 (#318)
- github.com/labstack/echo/v4 v4.13.3 => v4.13.4 (#318)

## [0.14.0] - 2025-07-30

### Added
- `pool.container-ops-poll-interval` option to control polling behavior for container operations (#315)

### Fixed
- Expiration parameter using pre-2.18 API meaning of EpochDuration (blocks vs seconds, #313)
- Incorrect error code for wrong EACL tables (#315)

### Changed
- Default container-ops-timeout to 10s (previously dynamic, based on block time, #313)
- Network info is cached for half epoch duration now (#313)
- Default polling interval for container operations from fixed 1s to dynamic value based on block time (#315)

## [0.13.0] - 2025-07-22

### Fixed
- Panic on search v1 (#305, #308)

### Changed
- Peers list definition in config files (#302)
- `pool.container_ops_timeout` name to `pool.container-ops-timeout` (#307)

### Updated
- NeoFS SDK to v1.0.0-rc.13.0.20250715070617-c7038b450691 (API 2.18, #311)

### Upgrading from 0.12.0
Rename `pool.container_ops_timeout` option to `pool.container-ops-timeout`
if used. Update peer configuration from the old format:
```yaml
peers:
  0:
    address: node1.neofs:8080
    priority: 1
    weight: 1
```
to the new one:
```yaml
peers:
  - address: node1.neofs:8080
    priority: 1
    weight: 1
```

## [0.12.0] - 2025-04-30

### Added
- `logger.encoding` config option (#273)
- `logger.timestamp` config option (#273)
- `/v2/objects/{containerId}/search` entrypoint with `cursor` support (instead of `offset`) for objects search (#276, #294)
- Ability to request and return attributes for `search v2` (#277)
- `pool.container_ops_timeout` config option (#254)
- POST /containers API replacing the old PUT-based one (#287)
- Request processing histograms in metrics (#285)
- `MatchNumGT`, `MatchNumGE`, `MatchNumLT`, `MatchNumLE` operators to search (#260)

### Fixed
- Double JSON response output for failed PUT operation (#265)

### Changed
- Log sampling is disabled now (#258)
- Go 1.23+ is required to build now (#235)
- Maximum search limit shrunk from 10000 to 1000 (#276)
- Attribute-based GET and HEAD now return the latest (wrt `Timestamp` attribute) object from the first 1000 search results (#276)
- Incorrect HTTP codes returned in many cases (#291)
- More informative operation logs (#289)
- Implicit root object filter is removed from search, other object types can be searched for properly now (#298)

### Updated
- `github.com/nspcc-dev/neofs-sdk-go` dependency to `v1.0.0-rc.13` (#267)
- `github.com/nspcc-dev/neo-go` dependency to `v0.108.1` (#259, #267)
- `golang.org/x/crypto` dependency to 0.31.0 (#262)
- `github.com/stretchr/testify` dependency to `v1.10.0` (#267)
- `github.com/testcontainers/testcontainers-go` dependency to `v0.35.0` (#267)
- `github.com/getkin/kin-openapi` dependency to `v0.131.0` (#277)
- `github.com/labstack/echo/v4` dependency to `v4.13.3` (#277)

## [0.11.1] - 2024-10-28

### Changed
- Network settings are cached now for faster processing (#251)

### Fixed
- Gateway not reacting to network settings changes (#251)
- Incorrect request for container creation hangs indefinitely (#253)
- Incorrect HTTP codes returned in many cases (#252, #253)

## [0.11.0] - 2024-08-28

### Added
- WalletConnect auth scheme to `/objects/${cid}/by...` APIs (#236)
- Support for 'Range' headers (#241)

### Changed
- Go 1.22+ is required to build now (#98, #136)
- Default read/write timeouts to 60s (#244)

### Removed
- `fullBearer` parameter from all requests (it's autodetected now, #238)

### Updated
- github.com/nspcc-dev/neo-go dependency from v0.106.0 to v0.106.3 (#98)
- github.com/oapi-codegen/echo-middleware dependency from v1.0.1 to v1.0.2 (#98)
- github.com/labstack/echo/v4 dependency from v4.11.4 to v4.12.0 (#98)
- github.com/getkin/kin-openapi from v0.118.0 to v0.127.0 (#98)

## [0.10.1] - 2024-08-12

### Fixed
- Missing proper shutdown for Pprof and Prometheus services (#227)
- Missing Content-Type header in responses for HEAD requests (#232)

### Changed
- More efficient buffering for PUT requests (#225)

## [0.10.0] - 2024-06-10

### Fixed
- Documentation for the `server` section (#220)
- "unknown config parameter listen-address" warning (#220)

### Changed
- `external-address` configuration behavior to include scheme (#218)
- Timestamp is no longer logged if program is not running in TTY (#222)

### Updating from 0.9.0

Notice that the configuration parameter `external-address` in the
`server.endpoints` section now also includes the scheme (http/https), not just
the host and port. If `external-address` is not set, it will be generated from
`address` and `tls.enabled`.

## [0.9.0] - 2024-05-30

### Added
- HEAD request handling for documentation (#199)
- Darwin binaries (#204)
- `network-info` path to request network parameters (#198)
- Proper TLS server support (#200)
- DefaultTimestamp configuration (#209)
- New upload/download APIs (#206, #210, #211, #214)

### Changed
- github.com/nspcc-dev/neofs-sdk-go dependency to v1.0.0-rc.12 (#191, #176, #212)
- golang.org/x/net dependency to 0.23.0 (#201)
- Documentation to reflect known limitations (#196)
- github.com/nspcc-dev/neofs-api-go/v2 is no longer used (#176)
- Server listener configuration to conform to other NeoFS services (#200)
- github.com/nspcc-dev/neo-go dependency to v0.106.0 (#208)

### Updating from 0.8.3

Notice that configuration parameters in the `server` section were reorganized.
For example e.g.`server.schema` and `tls-listen-limit` were removed, and some
others were moved inside the array `endpoints`. Check your configuration with
the help of the [gate-configuration.md](./docs/gate-configuration.md) and
[config](./config/config.yaml). Also, flags in the command arguments were
changed.

A new upload object request has been introduced: `/objects/{containerId}`. This
is a POST request that accepts the `X-Attributes` header, where all custom
object attributes can be included in a JSON-formatted key-value map. Also, new
GET and HEAD requests are added for object downloading:
`/objects/{containerId}/by_id/{objectId}` and
`/objects/{containerId}/by_attribute/{attrKey}/{attrVal}`.
For more information, see the [migration documentation](./docs/migration-new-upload.md).
In the future, we plan to use these requests as the only option for object
upload and download. We recommend starting to use them now.

## [0.8.3] - 2024-03-25

### Fixed
- CORS for upload request (#187)

## [0.8.2] - 2024-03-21

### Fixed
- Fetching bearer token from cookie (#179)
- CORS for auth bearer and other requests (#180, #182)

## [0.8.1] - 2024-03-21

### Fixed
- Incorrect answer to OPTIONS request (#169)
- Garbage in "object not found" error messages (#174)
- Missing additional data in some error messages (#175)
- Incorrect ExternalAddress option handling (#165)

## [0.8.0] - 2024-03-19

### Fixed
- Handling nested path in get_by_attribute API (#153)
- Static MIME type defined for APIs with dynamic one (#153)

### Changed

- OpenAPI specification was updated to 3.0.1 version (#153)
- Bumped google.golang.org/protobuf dependency from 1.32.0 to 1.33.0

### Updating from 0.7.2

Notice that server.scheme setting is an array, it was not enforced in the
previous version (it worked fine with a string), but 0.8.0 will not work with
this incorrect configuration, so please check your configurations.

## [0.7.2] - 2024-03-13

### Fixed
- Response for GET and HEAD methods in `get_by_attribute` when object is not
  found (#155)
- Transform attribute key to Canonical MIME Header Key, which corresponds to
  the format used on upload (#155)

### Changed
- Simplified auth test, dropped the unnecessary `neofs-crypto` dependency (#150)
- Upgraded Go version to a minimum 1.20 and updated versions for GitHub Actions
  and workflows (#149, #152)

## [0.7.1] - 2024-02-19

### Added
- OPTIONS handling for HTTP-alike requests (#145)

### Fixed
- Improper non-bearer cookie handling (#142)
- Error messages (#142)
- Incorrect data returned from get APIs in some cases (#146)
- OPTIONS handling for all requests (#145)

## [0.7.0] - 2024-02-12

### Added
- Object getter compatible with HTTP gateway (#114, #127, #133)
- Object uploader compatible with HTTP gateway (#124)
- External address show in documentation can be configured now (#134)

### Fixed
- Bump NeoFS SDK dependency fixing "no healthy client" problem (#128)

### Changed
- Bump google.golang.org/grpc from 1.57.0 to 1.57.1 (#120)
- Bump golang.org/x/crypto from 0.16.0 to 0.17.0 (#123)
- Bump NeoGo dependency to 0.105.1 (#128)
- Bump go-openapi dependencies (#128)
- "/" now redirects to documentation page (#130)
- Gateway version doesn't have "v" prefix now (#135)
- Documentation is completely embedded into the specification now (#138)

## [0.6.0] - 2023-10-19

### Added
- Stop pool dial on SIGINT (#76)
- Unauthenticated GET/SEARCH requests (#2)
- Version metric (#102)

### Fixed
- Panic when getting an empty object (#79)

### Changed
- Configuration parameters (#66, #71)
- Build releases with Go 1.20 (#86)
- Drop support for Go 1.17, 1.18 (#86, #107)
- Use SDK 1.0.0-rc.11 (#86, #91, #96, #104, #107)
- Use NeoGo 0.102.0 (#107)
- Use go.uber.org/zap 1.26.0 (#107)
- Use newer go-openapi modules (#107)
- Use golang.org/x/net 0.17.0 (#108)

### Updating from v0.5.0

Now all pool config parameters moved to `pool` section. So you need to change:

* `peers` -> `pool.peers` (`REST_GW_PEERS` -> `REST_GW_POOL_PEERS`)
* `node-dial-timeout` -> `pool.node-dial-timeout` (`REST_GW_NODE_DIAL_TIMEOUT` -> `REST_GW_POOL_NODE_DIAL_TIMEOUT`)
* `healthcheck-timeout` -> `pool.healthcheck-timeout` (`REST_GW_HEALTHCHECK_TIMEOUT` -> `REST_GW_POOL_HEALTHCHECK_TIMEOUT`)
* `rebalance-timer` -> `pool.rebalance-timer` (`REST_GW_REBALANCE_TIMER` -> `REST_GW_POOL_REBALANCE_TIMER`)
* `pool-error-threshold` -> `pool.error-threshold`

Besides all other parameters that doesn't belong any section, now in `server` section:
* `listen-address` -> `server.listen-address`

The same should be done for the following parameters as well:
```
scheme, cleanup-timeout, graceful-timeout, max-header-size, listen-limit, keep-alive, read-timeout, write-timeout,
tls-listen-address, tls-certificate, tls-key, tls-ca, tls-listen-limit, tls-keep-alive, tls-read-timeout, tls-write-timeout
```

Environment variables should be changed appropriately.

## [0.5.0] "Undercity" - 2022-10-07

### Added
- ACL sanity checks (#68, #69)
- Cross platform builds (#26)

### Fixed
- Fix expiration epoch calculation (#62)
- Typos in Makefile (#65)
- CORS for authentication (#73)

### Changed
- Update go version for build to 1.19 (#61)

## [0.4.0] "Shadowglen" - 2022-08-30

### Fixed
- NeoFS client metrics (#52)
- Panic in go1.19 build (#53)
- Add CORS Allow-Origin header (#56)

### Added
- Canned ACL in container info (#38)
- Native bearer token support (#32)
- `Keys` target in extended ACL (#54)

### Changed
- Unify application version format (#49)

## [0.3.0] "Thunder Bluff" - 2022-08-15

### Added
- CORS headers (#39)
- Expose metrics (#44)
- Documentation for default params (#45)
- Route to get NeoFS balance (#33)
- New field for object search response (#40)
- Building in docker (#46)

### Removed
- Drop GO111MODULE from builds (#34)

## [0.2.1] "Razor Hill" - 2022-07-22

### Fixed
- Fix application version (#30)

## [0.2.0] "Orgrimmar" - 2022-07-22

### Added
- Support macOS build (#18)

### Changed
- Update version calculating (#20)
- New error response and auth request format (#15)
- NeoFS SDK version update (#16)
- Set container attributes in body rather than in headers (#25)

### Fixed
- Fix .env variables in sample config (#22)
- Fix typos and examples in spec (#24)

## Older versions

Please refer to [GitHub releases](https://github.com/nspcc-dev/neofs-rest-gw/releases/) for older releases.

[0.2.0]: https://github.com/nspcc-dev/neofs-rest-gw/compare/v0.1.0...v0.2.0
[0.2.1]: https://github.com/nspcc-dev/neofs-rest-gw/compare/v0.2.0...v0.2.1
[0.3.0]: https://github.com/nspcc-dev/neofs-rest-gw/compare/v0.2.0...v0.3.0
[0.4.0]: https://github.com/nspcc-dev/neofs-rest-gw/compare/v0.3.0...v0.4.0
[0.5.0]: https://github.com/nspcc-dev/neofs-rest-gw/compare/v0.4.0...v0.5.0
[0.6.0]: https://github.com/nspcc-dev/neofs-rest-gw/compare/v0.5.0...v0.6.0
[0.7.0]: https://github.com/nspcc-dev/neofs-rest-gw/compare/v0.6.0...v0.7.0
[0.7.1]: https://github.com/nspcc-dev/neofs-rest-gw/compare/v0.7.0...v0.7.1
[0.7.2]: https://github.com/nspcc-dev/neofs-rest-gw/compare/v0.7.1...v0.7.2
[0.8.0]: https://github.com/nspcc-dev/neofs-rest-gw/compare/v0.7.2...v0.8.0
[0.8.1]: https://github.com/nspcc-dev/neofs-rest-gw/compare/v0.8.0...v0.8.1
[0.8.2]: https://github.com/nspcc-dev/neofs-rest-gw/compare/v0.8.1...v0.8.2
[0.8.3]: https://github.com/nspcc-dev/neofs-rest-gw/compare/v0.8.2...v0.8.3
[0.9.0]: https://github.com/nspcc-dev/neofs-rest-gw/compare/v0.8.3...v0.9.0
[0.10.0]: https://github.com/nspcc-dev/neofs-rest-gw/compare/v0.9.0...v0.10.0
[0.10.1]: https://github.com/nspcc-dev/neofs-rest-gw/compare/v0.10.0...v0.10.1
[0.11.0]: https://github.com/nspcc-dev/neofs-rest-gw/compare/v0.10.1...v0.11.0
[0.11.1]: https://github.com/nspcc-dev/neofs-rest-gw/compare/v0.11.0...v0.11.1
[0.12.0]: https://github.com/nspcc-dev/neofs-rest-gw/compare/v0.11.1...v0.12.0
[0.13.0]: https://github.com/nspcc-dev/neofs-rest-gw/compare/v0.12.0...v0.13.0
[0.14.0]: https://github.com/nspcc-dev/neofs-rest-gw/compare/v0.13.0...v0.14.0
[0.14.1]: https://github.com/nspcc-dev/neofs-rest-gw/compare/v0.14.0...v0.14.1
[0.14.2]: https://github.com/nspcc-dev/neofs-rest-gw/compare/v0.14.1...v0.14.2
[0.15.0]: https://github.com/nspcc-dev/neofs-rest-gw/compare/v0.14.2...v0.15.0
[0.15.1]: https://github.com/nspcc-dev/neofs-rest-gw/compare/v0.15.0...v0.15.1
[0.16.0]: https://github.com/nspcc-dev/neofs-rest-gw/compare/v0.15.1...v0.16.0
[0.17.0]: https://github.com/nspcc-dev/neofs-rest-gw/compare/v0.16.0...v0.17.0
[0.17.1]: https://github.com/nspcc-dev/neofs-rest-gw/compare/v0.17.0...v0.17.1
[0.18.0]: https://github.com/nspcc-dev/neofs-rest-gw/compare/v0.17.1...v0.18.0
[0.19.0]: https://github.com/nspcc-dev/neofs-rest-gw/compare/v0.18.0...v0.19.0
[0.19.1]: https://github.com/nspcc-dev/neofs-rest-gw/compare/v0.19.0...v0.19.1
[0.20.0]: https://github.com/nspcc-dev/neofs-rest-gw/compare/v0.19.1...v0.20.0
[0.21.0]: https://github.com/nspcc-dev/neofs-rest-gw/compare/v0.20.0...v0.21.0
[0.22.0]: https://github.com/nspcc-dev/neofs-rest-gw/compare/v0.21.0...v0.22.0
[Unreleased]: https://github.com/nspcc-dev/neofs-rest-gw/compare/v0.22.0...master
