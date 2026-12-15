# Security policy

## Report a vulnerability privately

Use [GitHub private vulnerability reporting](https://github.com/0xkahuna/wag-conformance-suite/security/advisories/new) when available. If GitHub does not offer that option, open an issue titled “Private security contact requested” and mention @big-kahuna-burger. Include only a way to reach you privately. Wait for a private channel before sharing details.

In the private report, include the affected version or commit, the command you ran, the expected and observed behavior, and the impact. Use a minimal reproducer with disposable keys and synthetic identities. Never share a live grant, access token, private key or unredacted log.

Report security-sensitive false passes privately too. For example, a checker accepting a grant signed by an untrusted key could mislead someone evaluating an issuer.

## Scope

Report issues against the latest release or `main`. The reference server is an in-memory test fixture. Run exchanges only against isolated test systems you control. Report vulnerabilities in a third-party issuer or server directly to its operator.
