# Contributing

## Build

```bash
git submodule update --init --recursive
./scripts/regen-codecs.sh
cmake -B build -DCMAKE_EXPORT_COMPILE_COMMANDS=ON && cmake --build build -j
ctest --test-dir build --output-on-failure -E integration_castell
```

OpenSSL >= 3.0.13 (3.0.2 has an EVP_PKEY regression that breaks ECDSA/ECIES).

`pki.integration_castell` (label `live`) hits a public CCMS testbed limited to EC 10/min
and AT 30/min per IP. Run it with `ctest --test-dir build -L live`, never in a loop. CI runs it
on pushes to main and nightly.

## Lint

CI runs both tools with `--warnings-as-errors` on the file list in `.github/workflows/ci.yml`.

```bash
clang-format --dry-run --Werror src/*.cpp src/cli/*.{cpp,hpp} src/internal/*.{cpp,hpp} \
  src/test/*.cpp include/v2xpki/*.hpp tools/pki-provisioner/*.{cpp,hpp} examples/*.cpp
clang-tidy --extra-arg=-std=c++17 -p build --warnings-as-errors='*' \
  src/*.cpp src/cli/*.cpp src/internal/*.cpp tools/pki-provisioner/*.cpp examples/*.cpp
```

## Conventions

- English only.
- Errors are returned as `Result<T>` / `Status`. Use `enum class`, `constexpr`, `std::chrono`
  and RAII (`AsnPtr`, OpenSSL `unique_ptr` aliases).
- The asn1c `extern "C"` coupling stays in `src/internal/`.

## Pull requests

- One concern per PR. Add tests for any behavior change.
- Golden-bytes tests stay byte-identical unless the PR changes the wire format on purpose.
- If you touch the request/response path, run the `live` tests and report the result.
