# v2x-pki-client

[![CI](https://github.com/mikelngelous/v2x-pki-client/actions/workflows/ci.yml/badge.svg)](https://github.com/mikelngelous/v2x-pki-client/actions/workflows/ci.yml)
[![Live PKI (nightly)](https://github.com/mikelngelous/v2x-pki-client/actions/workflows/ci.yml/badge.svg?event=schedule)](https://github.com/mikelngelous/v2x-pki-client/actions/workflows/ci.yml?query=event%3Aschedule)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![C++17](https://img.shields.io/badge/C%2B%2B-17-blue.svg)](CMakeLists.txt)

A standalone ETSI C-ITS PKI client. It implements TS 102 941 enrolment and
authorization, with IEEE 1609.2 signatures and COER on the wire.

NIST P-256 and Brainpool P-256r1 are validated end-to-end against a live CCMS
testbed. Brainpool P-384r1 is implemented in the crypto and codec layers and has
an open issue in AT signing/encoding. `PlaintextFileKeyStore` is for development
only ([SECURITY.md](SECURITY.md)).

## Build

```bash
git submodule update --init --recursive
./scripts/regen-codecs.sh        # generate ASN.1 codecs into generated/
cmake -B build && cmake --build build -j
```

## CLI

`v2x-pki-client <command>`:

| Command | What it does |
|---|---|
| `healthz` / `version` | Query the server's health and version |
| `info` | Show the client version and supported algorithms |
| `discover` | Run CCMS trust discovery (TLM → ECTL → CTL) |
| `fetch-trust` | Fetch the RCA, TLM and MA certificates |
| `lookup-cert` | Fetch a certificate by HashedId8 |
| `fetch-ectl` | Fetch the European Certificate Trust List |
| `fetch-crl` | Fetch and verify a Root CA's CRL |
| `verify-hid8` | Compute the HashedId8 of a local certificate and, if `--hid8` is given, check it |
| `enrol` | Request an Enrolment Credential (EC) |
| `request-at` | Request an Authorization Ticket (AT) |

`pki-provisioner` fetches trust, enrols an EC and rotates ATs to disk for V2X
stacks that consume per-station credentials as files.

## Library

Four static libraries in namespace `v2xpki::`:

| Target | Contents |
|---|---|
| `v2xpki-codecs` | ASN.1 codecs (IEEE 1609.2 + TS 102 941) |
| `v2xpki-crypto` | ECDSA, ECIES, key storage |
| `v2xpki-transport` | HTTP client + trust chain validation |
| `v2xpki-facade` | High-level enrolment/authorization API |

Consumers link only `v2xpki::facade`, installed or vendored:

```cmake
# installed
find_package(v2xpki REQUIRED)
target_link_libraries(my_app PRIVATE v2xpki::facade)

# vendored as a git submodule (clone it with --recursive: asn1c-mouse's skeletons are nested)
add_subdirectory(third_party/v2x-pki-client)
target_link_libraries(my_app PRIVATE v2xpki::facade)
```

As a subproject, `V2XPKI_BUILD_TESTS` and `V2XPKI_BUILD_TOOLS` default to OFF.
`generated/` is not versioned. Run `scripts/regen-codecs.sh` before the first build, or
from your configure step.

## Dependencies

- OpenSSL >= 3.0.13
- libcurl >= 7.80
- CMake >= 3.16
- C++17 compiler

## License

Apache-2.0. Maintained by Miguel Fornell.
