// SPDX-FileCopyrightText: 2026 big-kahuna-burger
// SPDX-License-Identifier: Apache-2.0

package suite

// Plan02 pins both the inventory and the executable fixture assumptions.
// Keep IDs stable when a later draft changes the strength of a requirement.
const Plan02 = "wag-02/es256-v1"

type Requirement struct {
	ID       string `json:"id"`
	Role     string `json:"role"`
	Section  string `json:"section"`
	Strength string `json:"strength"`
	Check    string `json:"check"`
}

var draft02 = []Requirement{
	{"ISS-01", "issuer", "5.1", "MUST", "Sign a WAG for the expected workload and authorization server"},
	{"ISS-02", "issuer", "5.1", "MUST", "Match the provider, signing key, audience and required claims"},
	{"ISS-03", "issuer", "4", "MUST", "Keep subjects stable and distinct for sampled workloads in a partition"},
	{"ISS-04", "issuer", "4", "MUST NOT", "Reassign an identifier after workload retirement"},
	{"ISS-05", "issuer", "5.1", "MUST NOT", "Use the WAG type for other JWTs"},
	{"ISS-06", "issuer", "5.1", "SHOULD", "Limit display nicknames to 64 characters"},
	{"ISS-07", "issuer", "5", "PROFILE", "Keep assertions within the 60-second benchmark"},
	{"ISS-20", "issuer", "5", "SHOULD", "Keep assertions short-lived for the deployment"},
	{"ISS-08", "issuer", "6.1", "SHOULD", "Publish provider keys at a URL"},
	{"ISS-09", "issuer", "5.1", "MUST", "Use distinct jti values across fresh grants in a partition"},
	{"ISS-10", "issuer", "6.1", "PROFILE", "Verify a new signing key without changing workload identity"},
	{"ISS-11", "issuer", "5.1", "MUST", "Use oauth-wag+jwt and a signature from the configured provider"},
	{"ISS-12", "issuer", "5.1", "REQUIRED", "Use an exact HTTPS iss with no query or fragment"},
	{"ISS-13", "issuer", "5.1", "REQUIRED", "Supply an opaque, case-sensitive sub"},
	{"ISS-14", "issuer", "5.1", "REQUIRED", "Address a single authorization server in aud"},
	{"ISS-15", "issuer", "5.1", "REQUIRED", "Supply exp, iat and jti"},
	{"ISS-16", "issuer", "5.1", "CONDITIONAL", "If present, scope uses OAuth scope syntax; additional claims are permitted"},
	{"ISS-17", "issuer", "5", "CONDITIONAL", "Use urn:ietf:params:oauth:token-type:wag where a token type identifier is needed"},
	{"ISS-18", "issuer", "5.1", "PROFILE", "Use ES256 for this interoperability plan"},
	{"ISS-19", "issuer", "5.1", "CONDITIONAL", "If present, nickname is a display string"},
	{"AGENT-01", "agent", "5", "RECOMMENDED", "Send the target resource with the JWT bearer request"},
	{"AGENT-02", "agent", "5", "MAY", "Present the grant without client authentication"},
	{"META-01", "server", "8", "SHOULD", "If publishing metadata, advertise the WAG profile"},
	{"META-02", "server", "8", "MUST", "Advertising WAG also requires the JWT bearer grant"},
	{"AS-01", "server", "5,7", "PROFILE", "Refuse the denied resource with invalid_target"},
	{"AS-02", "server", "5", "PROFILE", "Accept first use without client authentication"},
	{"AS-03", "server", "5", "MUST NOT", "Issue a refresh token for any successful exchange"},
	{"AS-04", "server", "6.2", "PROFILE", "Narrow the grant to the allowed scope"},
	{"AS-05", "server", "5", "PROFILE", "Return a positive access lifetime within 60 seconds"},
	{"AS-24", "server", "5", "SHOULD NOT", "Let access significantly outlive the assertion"},
	{"AS-06", "server", "9", "PROFILE", "Enforce single-use after successful redemption"},
	{"AS-07", "server", "4", "MUST", "Preserve case for another unseen subject"},
	{"AS-08", "server", "10", "MUST NOT", "Use a display nickname as identity or authority"},
	{"AS-09", "server", "6.2,7", "PROFILE", "Refuse the denied scope with invalid_scope"},
	{"AS-10", "server", "5", "MUST NOT", "Require per-agent registration"},
	{"AS-11", "server", "5.1", "MUST", "Accept the AS issuer identifier as audience"},
	{"AS-12", "server", "5.1", "MAY", "Also accept the token endpoint as audience"},
	{"AS-13", "server", "6.1", "MUST NOT", "Use issuer metadata whose issuer differs from registration"},
	{"AS-14", "server", "6.1", "MUST", "Match at most one registration"},
	{"AS-15", "server", "6.1", "MUST", "Scope sub and jti to the matched registration"},
	{"AS-16", "server", "6.2", "MUST NOT", "Assume equal claims from different providers have the same meaning"},
	{"AS-17", "server", "6.3", "RECOMMENDED", "Use dedicated issuers, otherwise prefer the tenant selector"},
	{"AS-18", "server", "6.3", "CONDITIONAL", "Require the configured claim and value for shared issuers"},
	{"AS-19", "server", "7", "SHOULD", "Describe whether platform or administrator action is needed"},
	{"AS-20", "server", "7", "SHOULD", "Provide a remediation URI for actionable errors"},
	{"AS-21", "server", "5", "MAY", "Reject an omitted resource with invalid_target"},
	{"AS-22", "server", "5.1,6.2", "MAY", "Apply local claims policy and grant a subset of asserted scopes"},
	{"AS-23", "server", "6.1", "MUST", "Verify only with configured issuer keys, never JWT-supplied keys or URLs"},
	{"RS-01", "server", "4", "MUST", "Associate records with provider and case-sensitive subject"},
	{"RS-02", "resource", "6.2", "PROFILE", "Allow ticket reads but no writes"},
	{"RS-03", "resource", "5", "PROFILE", "Reject a grant presented as an access token"},
	{"RS-04", "server", "5", "SHOULD", "Restrict access to the selected resource"},
	{"RS-05", "resource", "10", "MUST NOT", "Use a forwarded nickname for identification or access"},
	{"JWT-01", "server", "6.1,7", "MUST", "Reject another JWT type"},
	{"JWT-02", "server", "6.1,7", "MUST", "Reject an unregistered issuer, comparing exact strings"},
	{"JWT-03", "server", "5.1,7", "MUST", "Reject an audience array"},
	{"JWT-04", "server", "5.1,7", "MUST", "Require the workload subject"},
	{"JWT-05", "server", "5.1,7", "MUST", "Require the assertion identifier"},
	{"JWT-06", "server", "5.1,7", "MUST", "Require issued-at"},
	{"JWT-07", "server", "5.1,7", "MUST", "Require expiration"},
	{"JWT-08", "server", "5.1,7", "MUST", "Reject expired assertions"},
	{"JWT-09", "server", "6.1,7", "MUST", "Reject a different signing key"},
	{"JWT-10", "server", "5.1,7", "MUST", "Reject an unrelated audience"},
}
