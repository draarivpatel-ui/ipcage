# ipcage

Zero-dependency IPv4, IPv6, tunnel-unwrapping, CIDR, and cloud-metadata SSRF firewall enforcement for Node.js.

`ipcage` is a pure, deterministic, offline security library. It does not perform network lookups, DNS resolution, socket connections, file reads, or system probing. Given an IP literal, it answers exactly what that literal is, which transition encoding can hide inside it, which special-purpose ranges contain it, and whether a fail-closed firewall policy should allow it.

## Why this exists

SSRF filters fail when application code and URL parsers interpret the same address differently. Common bypasses include decimal integer IPv4 (`2130706433`), octal IPv4 (`0177.0.0.1`), hexadecimal IPv4 (`0x7f.0.0.1`), shorthand IPv4 (`127.1`), IPv4-mapped IPv6 (`::ffff:127.0.0.1`), NAT64, 6to4, Teredo, and ISATAP.

`ipcage` rejects ambiguous input by default and separately unwraps IPv4 addresses embedded in IPv6 transition mechanisms. A private or cloud-metadata target does not become safe because it was encoded as IPv6.

## Install

```sh
npm install ipcage
```

Requires Node.js 18 or newer. There are no runtime dependencies and no development dependencies.

## Quick start

```js
import { checkIp, classifyIp, createIpPolicy } from 'ipcage';

console.log(classifyIp('::ffff:169.254.169.254'));
// valid IPv6 input, canonicalized as ::ffff:169.254.169.254,
// embedded IPv4 169.254.169.254, scope metadata

console.log(checkIp('::ffff:169.254.169.254').allowed);
// false

console.log(checkIp('8.8.8.8').allowed);
// true

const internalPolicy = createIpPolicy({ allowPrivate: true });
console.log(checkIp('10.0.0.8', internalPolicy).allowed);
// true
```

CommonJS works too.

```js
const { checkIp } = require('ipcage');
console.log(checkIp('127.0.0.1').allowed); // false
```

## Strict parsing model

Valid IPv4 input is exactly four decimal octets in canonical dotted form. These forms are rejected by default:

- octal parts such as `0177.0.0.1`
- hexadecimal parts such as `0x7f.0.0.1`
- single integer forms such as `2130706433` or `0x7f000001`
- shorthand forms such as `127.1` and `127.0.1`
- leading zeroes such as `010.0.0.1`
- trailing dots
- whitespace, ASCII control characters, C1 controls, bidi controls, invisible format characters, and zone identifiers

Use `detectAmbiguousIpv4(input)` to diagnose how legacy parsers may interpret those strings. It reports a strict result, legacy normalized result, overflow state, form labels, and typed findings. This function is diagnostic and does not make strict parsing less safe.

IPv6 parsing supports full IPv6 syntax, bracketed literals such as `[::1]`, strict embedded IPv4 such as `::ffff:127.0.0.1`, and RFC 5952 canonical output. Multiple compression markers, too many groups, empty groups outside compression, oversized groups, invalid hex, ambiguous embedded IPv4, whitespace, control characters, and zone identifiers are rejected. Zone identifiers can be accepted only by explicit opt-in with `allowZoneIds: true`.

## Tunnel unwrapping

`parseIp` and `classifyIp` detect and unwrap these transition encodings:

| Encoding | Example | Embedded result |
| --- | --- | --- |
| IPv4-mapped | `::ffff:169.254.169.254` | `169.254.169.254` |
| IPv4-translated | `::ffff:0:169.254.169.254` | `169.254.169.254` |
| IPv4-compatible deprecated | `::169.254.169.254` | `169.254.169.254` |
| NAT64 well-known | `64:ff9b::a9fe:a9fe` | `169.254.169.254` |
| NAT64 local-use | `64:ff9b:1:c000:2:100::` | `192.0.2.1` |
| 6to4 | `2002:a9fe:a9fe::1` | `169.254.169.254` |
| Teredo | `2001:0:a9fe:a9fe:0:ffff:5601:5601` | extracted XOR-decoded client IPv4 |
| ISATAP | `fe80::5efe:a9fe:a9fe` or `fe80::200:5efe:a9fe:a9fe` | `169.254.169.254` |

Classification evaluates the embedded IPv4 target as well as the outer IPv6 address. For `64:ff9b:1::/48`, where RFC 8215 intentionally leaves the translation layout local, ipcage evaluates every RFC 6052 layout that can fit in the prefix and treats the most security-sensitive plausible embedded IPv4 as the effective target. Therefore `::ffff:169.254.169.254`, NAT64 metadata forms, 6to4 metadata forms, Teredo metadata forms, and ISATAP metadata forms all classify as metadata.

## Special-purpose and metadata ranges

The classifier covers the current IANA special-purpose registries, including loopback, unspecified, RFC 1918 private space, CGNAT shared space, link-local, unique-local IPv6, multicast, broadcast, reserved Class E, IETF protocol assignments, documentation, benchmarking, discard, dummy, service anycast, SRv6, and transition ranges.

Cloud metadata and cloud-control endpoints receive a dedicated metadata scope. Included endpoints are:

- `169.254.169.254`
- `169.254.170.2`
- `100.100.100.200`
- `168.63.129.16`
- `192.0.0.192`
- `fd00:ec2::254`

## Firewall policy

`createIpPolicy()` is fail-closed for every non-public category. Public unicast IP addresses are allowed. Private, loopback, link-local, CGNAT, metadata, tunnel, documentation, benchmark, multicast, reserved, unspecified, broadcast, protocol, and discard scopes are denied unless explicitly allowed.

```js
import { createIpPolicy, checkIp } from 'ipcage';

const policy = createIpPolicy({
  denyCidrs: ['8.8.8.8/32'],
  allowCidrs: ['10.20.0.0/16'],
  allowTunnels: false
});

checkIp('8.8.8.8', policy).reason;          // deny-cidr
checkIp('10.20.3.4', policy).reason;        // allow-cidr
checkIp('::ffff:10.20.3.4', policy).reason; // tunnel-transition
```

Deny CIDRs always override allow CIDRs. IPv4 CIDRs also match the embedded IPv4 address inside IPv6 transition encodings, so a deny rule for `169.254.169.254/32` catches IPv4-mapped, NAT64, 6to4, Teredo, and ISATAP representations of that target. IPv4-mapped IPv6 CIDRs also match the equivalent plain IPv4 address, so rules such as `::ffff:127.0.0.0/112` apply to `127.0.0.0/16` address space.

Allow CIDRs are explicit network exceptions for ordinary private or special-use space. They do not weaken two separate confirmations: a tunnel representation still requires `allowTunnels: true`, and a cloud metadata target still requires `allowMetadata: true`. A tunnel prefix whose embedded IPv4 cannot be resolved remains denied even when tunnels are otherwise allowed.

The policy object, nested CIDR sets, reports, findings, ranges, and parsed results are frozen.

## Trusted client IP extraction

`extractClientIp(headers, options)` implements right-to-left trusted-proxy extraction for `X-Forwarded-For` and RFC 7239 `Forwarded`. The immediate peer `remoteAddress` is required. If that peer is not inside the configured CIDR trust set, forwarding headers are ignored.

```js
import { extractClientIp } from 'ipcage';

const result = extractClientIp(
  { 'x-forwarded-for': '198.51.100.8, 10.0.0.4' },
  {
    remoteAddress: '10.0.0.2',
    trustedProxies: ['10.0.0.0/8']
  }
);

console.log(result.ip); // 198.51.100.8
```

RFC 7239 bracketed IPv6, quoted values, optional ports, multiple header values, arrays, Maps, and duplicate object keys with different case are handled deterministically. A malformed first untrusted entry produces `ip: null` rather than skipping leftward into attacker-controlled entries.

## CLI

```sh
ipcage parse ::ffff:127.0.0.1
ipcage classify 169.254.169.254 --json
ipcage check 10.0.0.8 --allow-private
ipcage check ::ffff:169.254.169.254 --json
ipcage match ::ffff:127.0.0.1 127.0.0.0/8
ipcage cidr-match 8.8.8.8 8.8.8.0/24 10.0.0.0/8
```

Exit code `0` means allowed or matched. Exit code `1` means blocked, unsafe, invalid, or unmatched. Exit code `2` means CLI usage error. Standard input is byte capped and only one terminal newline is removed. Terminal output neutralizes hidden, control, bidi, and Unicode line separator characters.

## API summary

- `parseIp(input, options)`
- `canonicalizeIp(input, options)`
- `classifyIp(input, options)`
- `isPublicIp(input, options)`
- `detectAmbiguousIpv4(input)`
- `parseCidr(cidr, options)`
- `createCidrSet(cidrs, options)`
- `createIpPolicy(options)`
- `checkIp(input, policy)`
- `assertPublicIp(input, policy)`
- `extractClientIp(headers, options)`
- `unwrapIpv6Tunnel(input, options)`

All parser errors are typed `IpCageError` instances with stable `IPCAGE_*` codes. TypeScript declarations are included.

## Out of scope

`ipcage` parses IP literals only. It does not parse URLs, resolve DNS names, detect DNS rebinding, enforce egress connectivity, or replace a network-layer firewall. A URL SSRF integration should parse and validate the URL separately, require an explicit IP literal or securely controlled resolution, and then pass the resulting literal to `ipcage`. DNS resolution and rebinding protection must pin and re-check the exact address used by the connection.

## Security boundary

The library is deterministic and offline. It does not perform network lookups. Its trust decisions are only as strong as the caller's integration. In particular, applications must not concatenate untrusted text into IP literals, must not enable ambiguous IPv4 compatibility unless they intentionally need legacy diagnostics, and must configure trusted proxy CIDRs accurately.

## License

MIT. See `LICENSE`.
