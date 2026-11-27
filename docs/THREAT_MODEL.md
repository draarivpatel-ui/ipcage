# Threat model

## Protected assets

`ipcage` is intended to stop server-side requests from reaching non-public infrastructure unless the application explicitly allows it. High-value targets include cloud instance metadata services, loopback services, private networks, link-local services, CGNAT infrastructure, and cloud control endpoints.

## Attacker capabilities

The attacker controls a string that application code intends to use as an IP literal. The attacker may choose decimal, octal, hexadecimal, shorthand, IPv6, IPv4-embedded IPv6, NAT64, 6to4, Teredo, or ISATAP spellings. The attacker may also control forwarding header entries when the application is behind a proxy.

## Security invariants

- Strict parsing is the default.
- No DNS or network state changes the result.
- IPv4 deny rules apply to embedded IPv4 transition targets.
- Cloud metadata is fail-closed.
- Tunnel encodings with an unresolved embedded IPv4 target are fail-closed even when tunnel representations are explicitly allowed.
- Deny rules override allow rules.
- A malformed first untrusted forwarding entry fails closed.
- Public output objects are immutable.

## Integration obligations

The caller must parse URLs correctly, control any DNS resolution path, pass the exact connection IP to `ipcage`, configure proxy trust correctly, and enforce the returned decision at the network connection point. The library cannot enforce policy if the application ignores the result or resolves a hostname again after validation.
