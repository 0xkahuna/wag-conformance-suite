# WAG Conformance Suite

[![WAG profile](https://github.com/0xkahuna/wag-conformance-suite/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/0xkahuna/wag-conformance-suite/actions/workflows/test.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Test OAuth Workload Authorization Grant (WAG) issuers and authorization servers in CI or locally. Check signed grants, track workload identity across key rotation, and verify how a server limits access to a resource.

The baseline is [draft-carleton-workload-authz-grant-02](https://www.ietf.org/archive/id/draft-carleton-workload-authz-grant-02.html), an exploratory Internet-Draft. This suite checks a specific ES256 interoperability profile. Passing is neither IETF certification nor a production readiness assessment.

## Quick start with GitHub Actions

Check a fresh assertion from your issuer. Set `WAG_ISSUER` and `WAG_AUDIENCE` as repository variables. Have your test harness write a disposable grant and an independently pinned public key to the runner's temporary directory before this step. Pass file paths, never tokens or private key contents.

```yaml
- name: Verify workload grant
  id: wag
  uses: 0xkahuna/wag-conformance-suite@9738effe24eeba09e13f1daa72de345c4d19e95f
  with:
    mode: check
    issuer: ${{ vars.WAG_ISSUER }}
    audience: ${{ vars.WAG_AUDIENCE }}
    key: ${{ runner.temp }}/issuer-public.pem
    input-file: ${{ runner.temp }}/grant.jwt
    format: junit
```

For a short-lived grant, run the action without inputs before minting it to warm the Go build cache. For [multiple samples](#qualify-an-issuer-across-grants), switch to `mode: issuer` and point `input-file` at the sample array. For a [server](#test-another-authorization-server), provide its local origin, policy file and disposable signing key instead.

## Try the exchange

With Go 1.27.5 or later, run the latest release without cloning this repository:

```sh
go run github.com/0xkahuna/wag-conformance-suite/cmd/wag@latest demo
```

Look for `FAIL=0`. The reference server deliberately omits a remediation URI (`AS-20`), so a warning is expected. The demo checks the reference exchange only. To test your own implementation, choose a [provider integration](#connect-a-provider).

For repeated use, run `go install github.com/0xkahuna/wag-conformance-suite/cmd/wag@latest` and put your Go bin directory on `PATH`. Use `wag` instead of `./wag` below. For [binary downloads and GitHub Actions](#install-without-a-local-go-toolchain), use a revision that includes those features. The original v0.1.0 release is source-only and lacks `-junit`.

To build this checkout instead:

```sh
go build -o wag ./cmd/wag
./wag plan -plan wag-02/es256-v1
./wag demo
./wag demo -json
```

The first build downloads the Go dependency. The binary runs offline with disposable keys. `demo` sends form-encoded requests directly to a local HTTP handler. No sockets, account, database or standing secrets are needed.

1. `build.example` signs a grant for `build/7`, addressed to `partner.example`, with `tickets:read tickets:write`.
2. The partner recognizes the issuer, verifies the grant and limits access to `tickets:read`. It issues an opaque access token for `tickets.example` without a refresh token.
3. The suite resolves that token against the resource, checks its identity and permissions, and checks that the grant itself cannot serve as an API token. It also checks a second subject, a changed nickname, restricted scopes, replay and invalid assertions.

The resource check is a token lookup, not a live business API call. The server is in memory: restart clears access tokens and replay state. Do not deploy this handler as a production service.

## Install without a local Go toolchain

### Release binaries

From [Releases](https://github.com/0xkahuna/wag-conformance-suite/releases), download `SHA256SUMS` and the matching binary from the same release. Choose `amd64` for Intel/AMD or `arm64` for Apple silicon and Windows or Linux on ARM.

| System  | Binary names                                     |
| ------- | ------------------------------------------------ |
| Linux   | `wag-linux-amd64`, `wag-linux-arm64`             |
| macOS   | `wag-darwin-amd64`, `wag-darwin-arm64`           |
| Windows | `wag-windows-amd64.exe`, `wag-windows-arm64.exe` |

Verify the checksum before running. For example, on Linux x86-64:

```sh
grep '  wag-linux-amd64$' SHA256SUMS | shasum -a 256 -c - &&
  chmod +x wag-linux-amd64 && ./wag-linux-amd64 demo
```

On macOS substitute the Darwin filename. On Windows compare `Get-FileHash .\wag-windows-amd64.exe -Algorithm SHA256` with the matching line, then run `.\wag-windows-amd64.exe demo`. To verify build provenance separately with GitHub CLI, run `gh attestation verify wag-linux-amd64 -R 0xkahuna/wag-conformance-suite` with your filename.

### GitHub Actions

The action runs in Go. Paths are relative to the calling workspace unless absolute. It fails the step on violations or missing evidence that prevents a verdict. Use `steps.wag.outputs.exit-code` to distinguish violations (`1`) from inconclusive runs or invalid settings (`2`). The `report` output points to the report file when one was generated, including on violations.

| Mode              | Inputs                                                                                                   |
| ----------------- | -------------------------------------------------------------------------------------------------------- |
| `check`           | `issuer`, `audience`, `key`, `input-file` (JWT). Optionally supply `claim` and `value` together.         |
| `issuer`          | Same inputs with JSON samples. Optional `next-key` and `publication` files for rotation and JWKS checks. |
| `server`          | `origin`, `server-config`, `signing-key`                                                                 |
| `plan`            | List the checks without running them.                                                                    |
| `demo`            | Run only the reference exchange.                                                                         |
| `setup` (default) | Install `wag` on `PATH` without evaluating a provider.                                                   |

Set `format` to `json` (default), `junit` or `text`. Set `strict: 'true'` to fail on warnings and profile differences. The default `plan` is `wag-02/es256-v1`.

To try report collection without a provider, save this as `.github/workflows/wag.yml`:

```yaml
name: WAG smoke test
on: [push, pull_request]
permissions:
  contents: read
jobs:
  wag:
    runs-on: ubuntu-latest
    steps:
      - uses: 0xkahuna/wag-conformance-suite@9738effe24eeba09e13f1daa72de345c4d19e95f
        id: wag
        with:
          mode: demo
          format: junit
      - uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4
        if: always() && steps.wag.outputs.report != ''
        with:
          name: wag-report
          path: ${{ steps.wag.outputs.report }}
```

Keep the CLI exit code as the CI gate. `-junit` writes one XML test case per check. Only `PASS` counts as passed. `INCONCLUSIVE` produces an error. Warnings and profile differences are skipped unless `-strict` makes them failures. Untested and inapplicable checks are skipped. A setup error can leave the report empty.

## Connect a provider

| What you have                                   | What to run                                    | What it can establish                           |
| ----------------------------------------------- | ---------------------------------------------- | ----------------------------------------------- |
| One fresh assertion and a trusted public key    | [`check`](#check-a-separate-issuer)            | Signature, audience and claims                  |
| Ordered samples and independent workload labels | [`issuer`](#qualify-an-issuer-across-grants)   | Identity continuity, reassignment and rotation  |
| A disposable local OAuth server                 | [`server`](#test-another-authorization-server) | Redemption, denials, metadata and replay policy |
| A Go handler and resource token resolver        | [Go adapter](#go-adapter)                      | Resource authorization and malformed grants     |

In CI, start your fixture and wait for readiness before testing it. Generate fresh samples in the same job. Upload only the report, never the input files. For an executable example of both roles see [the Node fixture](interop/peer.mjs).

## Check a separate issuer

Supply one fresh compact JWT on stdin. Obtain the trusted P-256 public key (PEM SubjectPublicKeyInfo) independently of the assertion. Use test credentials only. Never put a grant in a command argument or a report.

```sh
./wag check -issuer https://build.example \
  -audience https://partner.example/oidc -key issuer-public.pem -json < grant.jwt
```

For a shared issuer add, for example, `-claim tenant -value blue`. Exact issuer, partition and audience strings matter, including trailing slashes. The checker uses the current clock. It does not download keys, consume the assertion, check previous use or contact a token endpoint. A successful check says nothing about a server's acceptance policy.

## Qualify an issuer across grants

Collect fresh assertions in order from one provider partition. Supply independent workload labels from your test harness, never labels derived from `sub`. For example, issue twice for the same workload across a key rotation, retire it, then provision a different workload. Replace the placeholders with distinct compact JWTs:

```json
[
  { "workload": "first", "assertion": "<original>" },
  { "workload": "first", "assertion": "<replacement key>", "rotated": true, "retire_after": true },
  { "workload": "second", "assertion": "<new workload>", "rotated": true }
]
```

```sh
./wag issuer -issuer https://build.example -audience https://partner.example \
  -key current.pem -next-key next.pem -publication snapshot.json -json < samples.json
```

`-next-key` is optional. Once `rotated` is true all later samples must use the second pin. `retire_after` marks the final issuance for that identity. Without later evidence the retirement check stays untested. A repeated label and a different label are needed to demonstrate both stability and uniqueness. Each sample must still be valid at evaluation time. Limit assertions to 64 KiB each and stdin to 1 MiB.

For optional `-publication`, supply a capture like `{"issuer":"https://build.example","jwks_uri":"https://build.example/keys","jwks":{"keys":[]}}` with the actual public JWKs in `keys`. Capture the overlap window when testing two keys. The suite compares both pins to the capture. It never trusts the capture for signature verification or fetches the URL. The operator establishes the capture's provenance.

## Test another authorization server

Start an isolated server with the public half of a disposable P-256 key registered for the test issuer. Set `WAG_ORIGIN` in your job to the numeric loopback HTTP origin, including its port. The logical HTTPS identifiers below are never network destinations.

```yaml
- uses: 0xkahuna/wag-conformance-suite@9738effe24eeba09e13f1daa72de345c4d19e95f
  id: wag
  with:
    mode: server
    origin: ${{ env.WAG_ORIGIN }}
    server-config: wag.json
    signing-key: ${{ runner.temp }}/test-key.pem
```

Create `wag.json` in the workspace using your server's policy. These six values are examples. The two resources and the two individual scopes must each be distinct.

```json
{
  "issuer": "https://build.example",
  "audience": "https://partner.example/oidc",
  "resource": "https://tickets.example",
  "denied-resource": "https://billing.example",
  "scope": "tickets:read",
  "denied-scope": "tickets:write"
}
```

With that audience, the runner posts to `/oidc/token` and checks `/.well-known/oauth-authorization-server/oidc`. Override `token-path` and `metadata-path` with absolute paths if needed. The runner generates two subjects differing only in case unless you supply `subject` and `other-subject` together. The Action requires `server-config`; only the legacy CLI invocation without that flag uses the reference fixture.

```sh
./wag server -origin "$WAG_ORIGIN" -server-config wag.json -signing-key - -json < disposable-test-key.pem
```

The CLI signs locally and sends form requests. It does not send the private key. The transport rejects paths, DNS names and non-loopback origins, ignores proxies and redirects, and limits each reply to four seconds and 64 KiB of body data. `server` checks ordinary exchanges, denials, replay policy and metadata. Only the in-process adapter checks malformed grant variants and resolves opaque tokens.

### Go adapter

Use [`suite.Run`](suite/suite.go) in a local Go test. Replace `suite.Reference` with a setup function taking the suite's ephemeral `*ecdsa.PublicKey` and returning `(suite.Target, error)`. Register `suite.Issuer` once, configure `suite.Audience`, allow only `suite.Read` at `suite.Resource`, and start with no workloads. Do not share the issuer private key with the target.

The target supplies `http.Handler` for `GET /.well-known/oauth-authorization-server` and `POST /token`, and `Resolve(token, resource string) (wag.Access, bool)` for the resource's view of an access token. The resolver should use the target's own validation or lookup, never the expected answer. The runner assumes a fresh local target and doesn't scan remote endpoints. `ISS-01` checks the suite's signer; use `wag check` for a separate signer.

## Interpret a report

Pin `-plan wag-02/es256-v1` in CI. This is the only supported plan and the default. Unknown plans stop before execution. `plan -json` lists the inventory without running it. Compare reports by plan and ID. `check` produces an issuer report. Text output counts untested rows without printing each one.

Use `-json` for the [version 1 JSON Schema](report-v1.schema.json). The schema versions the report format independently of the protocol plan. Consumers should ignore additional fields. Removing required fields, changing their types or changing the verdict vocabulary requires a new schema version. To require a particular observation, test it explicitly after checking the CLI exit code:

```sh
./wag demo -json > report.json &&
  jq -e 'any(.results[]; .id == "AS-02" and .status == "PASS")' report.json
```

| Status           | Meaning                                                           |
| ---------------- | ----------------------------------------------------------------- |
| PASS             | Observed behavior matched this check.                             |
| FAIL             | Observed violation of a required or applicable conditional check. |
| WARNING          | Recommendation missed.                                            |
| PROFILE_MISMATCH | Different policy or optional behavior.                            |
| NOT_APPLICABLE   | A known condition does not apply.                                 |
| NOT_TESTED       | No observation. Require explicit PASS for coverage gates.         |
| INCONCLUSIVE     | The attempt lacked usable evidence, e.g. no baseline exchange.    |

Exit **1** for failures, also warnings and profile mismatches with `-strict`. Otherwise exit **2** for inconclusive results, no observations, invalid input or setup errors. Exit **0** otherwise, including successful inventory listing. Neither mode treats untested rows as passes.

See the [coverage map](PROFILE.md). To reproduce both independent roles, build the CLI above and run the Node 24 fixture. It uses only built-in modules, generates disposable keys and starts its own loopback server. Node is not needed by the CLI.

```sh
go test -race ./...
node interop/peer.mjs
```

## Test redemption and expiry

`go test ./suite -run TestRedemptionTimeline` runs two callers at the same virtual instant using `testing/synctest`. Only one can redeem the grant. The test checks access one nanosecond before expiry and exactly at expiry, while another grant remains active. It covers one in-memory server, not distributed replicas.

## Reproduce a fuzz failure

Ordinary Go tests replay the seeds for grant validity, issuer history and redemption. `make fuzz` explores new inputs for ten seconds per target by default. Pushes and pull requests run `make fuzz FUZZTIME=5s`. [WAG fuzzing](.github/workflows/fuzz.yml) runs longer checks nightly at 02:17 UTC or on manual dispatch. To explore one target locally:

```sh
go test ./suite -run '^$' -fuzz '^FuzzIssuerHistory$' -fuzztime=60s -parallel=2
```

If a run finds a failure, extract the `fuzz-inputs` artifact at the repository root and run the `go test -run` command from the failure log in the affected package. Commit the minimized input with the fix. The inputs contain time offsets or synthetic event bytes. Tests generate disposable keys and signed grants in memory.

## Code style

With Go, Node 24, pnpm and Make installed, run `make fmt` to rewrite files or `make check` to run the same read-only checks as CI. `make fmt-check` checks formatting alone. The first run downloads the tools pinned in the Makefile.

Go uses gofumpt with extra rules. Prettier formats the Node fixture, workflows, Markdown and configuration. Editors can read `.editorconfig` for indentation and line endings. `make check` also checks the Node fixture's syntax and runs `make lint`.

`make lint` runs `go vet` and golangci-lint, including its bundled Staticcheck with all checks enabled. [The lint configuration](.golangci.yml) adds checks for response body leaks, error handling, spelling and redundant assignments or conversions. Any `nolint` directive must name the linter and explain the exception.

See [Contributing](CONTRIBUTING.md) for test cases and pull requests. Follow the [security policy](SECURITY.md) to report a vulnerability.

## License

Copyright 2026 big-kahuna-burger

Licensed under the [Apache License, Version 2.0](LICENSE).
