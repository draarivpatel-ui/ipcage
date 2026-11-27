# Changelog

All notable changes to this project are documented in this file.

## 1.0.0

### Added

- Strict canonical IPv4 parser with explicit rejection of octal, hexadecimal, integer, shorthand, leading-zero, trailing-dot, whitespace, control-character, bidi, and zone-smuggling forms.
- `detectAmbiguousIpv4` diagnostics for legacy parser differentials.
- RFC 5952 IPv6 parser and canonicalizer with strict embedded IPv4 validation.
- IPv4-mapped, IPv4-translated, IPv4-compatible, NAT64, NAT64 local-use, 6to4, Teredo, and ISATAP tunnel unwrapping.
- IANA special-purpose and cloud metadata classification.
- Immutable CIDR objects and interval-backed immutable CIDR sets.
- Fail-closed SSRF policy engine with allow and deny CIDRs and category toggles.
- Trusted-proxy `X-Forwarded-For` and RFC 7239 `Forwarded` client extraction.
- ESM, CommonJS, TypeScript declarations, CLI, examples, CI, and comprehensive offline tests.
