# Contributing

For vulnerabilities, including security-sensitive false passes, follow [SECURITY.md](SECURITY.md). For other discrepancies, open an issue with the plan ID, check ID, expected verdict and actual verdict. Use synthetic examples only.

## Propose a check

1. Find the relevant row in [the coverage map](PROFILE.md). Cite the draft revision and section. Distinguish a draft requirement from a recommendation or a local profile choice.
2. Add a test that distinguishes the two behaviors. For example, compare a stable workload identity across key rotation with a different workload reusing a retired identity.
3. Explain what evidence the checker needs. A missing observation must never count as a pass. Update the coverage map if the interpretation changes.

## Run the checks

Use Go 1.27.5 or later, Node.js 24, pnpm 10 and Make. Run these commands from the repository root:

```sh
make fmt
make check
go test -race ./...
make fuzz FUZZTIME=5s
go build -o wag ./cmd/wag
./wag demo -plan wag-02/es256-v1 -json
node interop/peer.mjs
```

Keep pull requests focused on one behavior. Include the relevant check IDs and explain any verdict changes. For a fuzz regression, include the minimized synthetic input and the fix. See [reproducing fuzz failures](README.md#reproduce-a-fuzz-failure).

## Prepare a release

Run `make dist` to cross-compile the six standalone binaries and generate `dist/SHA256SUMS` with `shasum`. For distribution, run **Actions → Prepare WAG release** on `main` with a new version such as `v0.2.0`. The workflow tests the checkout, builds and attests the assets, and creates an unpublished draft. Check the target commit, compatibility statement, checksums and release notes before publishing. Never reuse a tag.
