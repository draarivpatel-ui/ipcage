/* IANA special-purpose range classification and SSRF-sensitive cloud metadata classification. */

import { CODE, IpCageError, IPCAGE_SEVERITY } from './errors.mjs';
import { parseIp, resolveParseOptions } from './ip.mjs';
import { parseIpv4 } from './ipv4.mjs';
import { parseIpv6 } from './ipv6.mjs';
import { deepFreeze, networkOf, uniqueStrings } from './utils.mjs';

function parseRangeAddress(text) {
  return text.includes(':') ? parseIpv6(text) : parseIpv4(text);
}

function makeRange(cidr, scope, name, extra) {
  const slash = cidr.lastIndexOf('/');
  if (slash <= 0) throw new Error('invalid internal range ' + cidr);
  const address = cidr.slice(0, slash);
  const prefixLength = Number(cidr.slice(slash + 1));
  const parsed = parseRangeAddress(address);
  const bits = parsed.version === 4 ? 32 : 128;
  const network = networkOf(parsed.integer, bits, prefixLength);
  return deepFreeze({
    cidr,
    name,
    scope,
    version: parsed.version,
    prefixLength,
    network,
    integerString: network.toString(10),
    ...(extra || {})
  });
}

function rangeList(entries) {
  return deepFreeze(entries.map((entry) => makeRange(entry[0], entry[1], entry[2], entry[3])));
}

export const IPV4_SPECIAL_RANGES = rangeList([
  ['169.254.169.254/32', 'metadata', 'cloud-metadata-ipv4', { providers: ['aws', 'gcp', 'azure', 'oracle', 'digitalocean'] }],
  ['169.254.170.2/32', 'metadata', 'aws-ecs-task-metadata', { providers: ['aws'] }],
  ['100.100.100.200/32', 'metadata', 'alibaba-cloud-metadata', { providers: ['alibaba'] }],
  ['168.63.129.16/32', 'metadata', 'azure-wireserver', { providers: ['azure'] }],
  ['192.0.0.192/32', 'metadata', 'cloud-metadata-192-0-0-192', { providers: ['cloud'] }],

  ['0.0.0.0/8', 'unspecified', 'ipv4-this-network'],
  ['0.0.0.0/32', 'unspecified', 'ipv4-this-host'],
  ['10.0.0.0/8', 'private', 'rfc1918-10'],
  ['100.64.0.0/10', 'cgnat', 'rfc6598-shared-address-space'],
  ['127.0.0.0/8', 'loopback', 'rfc1122-loopback'],
  ['169.254.0.0/16', 'link-local', 'rfc3927-link-local'],
  ['172.16.0.0/12', 'private', 'rfc1918-172'],
  ['192.0.0.0/24', 'protocol', 'ietf-protocol-assignments'],
  ['192.0.0.0/29', 'protocol', 'ipv4-service-continuity'],
  ['192.0.0.8/32', 'protocol', 'ipv4-dummy-address'],
  ['192.0.0.9/32', 'protocol', 'port-control-protocol-anycast'],
  ['192.0.0.10/32', 'protocol', 'turn-anycast'],
  ['192.0.0.170/32', 'protocol', 'nat64-dns64-discovery-170'],
  ['192.0.0.171/32', 'protocol', 'nat64-dns64-discovery-171'],
  ['192.0.2.0/24', 'documentation', 'test-net-1'],
  ['192.31.196.0/24', 'protocol', 'as112-ipv4'],
  ['192.52.193.0/24', 'protocol', 'amt'],
  ['192.88.99.0/24', 'protocol', '6to4-relay-anycast'],
  ['192.88.99.2/32', 'protocol', '6a44-relay-anycast'],
  ['192.168.0.0/16', 'private', 'rfc1918-192'],
  ['192.175.48.0/24', 'protocol', 'direct-delegation-as112'],
  ['198.18.0.0/15', 'benchmark', 'rfc2544-benchmarking'],
  ['198.51.100.0/24', 'documentation', 'test-net-2'],
  ['203.0.113.0/24', 'documentation', 'test-net-3'],
  ['224.0.0.0/4', 'multicast', 'ipv4-multicast'],
  ['240.0.0.0/4', 'reserved', 'ipv4-reserved-class-e'],
  ['255.255.255.255/32', 'broadcast', 'ipv4-limited-broadcast']
]);

export const IPV6_SPECIAL_RANGES = rangeList([
  ['fd00:ec2::254/128', 'metadata', 'aws-ipv6-metadata', { providers: ['aws'] }],

  ['::/128', 'unspecified', 'ipv6-unspecified'],
  ['::1/128', 'loopback', 'ipv6-loopback'],
  ['::/96', 'tunnel', 'ipv4-compatible-ipv6'],
  ['::ffff:0:0/96', 'tunnel', 'ipv4-mapped-ipv6'],
  ['::ffff:0:0:0/96', 'tunnel', 'ipv4-translated-ipv6'],
  ['64:ff9b::/96', 'tunnel', 'nat64-well-known'],
  ['64:ff9b:1::/48', 'tunnel', 'nat64-local-use'],
  ['100::/64', 'discard', 'discard-only'],
  ['100:0:0:1::/64', 'protocol', 'dummy-ipv6-prefix'],
  ['2001::/32', 'tunnel', 'teredo'],
  ['2001:1::1/128', 'protocol', 'port-control-protocol-anycast-v6'],
  ['2001:1::2/128', 'protocol', 'turn-anycast-v6'],
  ['2001:1::3/128', 'protocol', 'dns-sd-registration-anycast'],
  ['2001:2::/48', 'benchmark', 'ipv6-benchmarking'],
  ['2001:3::/32', 'protocol', 'amt-v6'],
  ['2001:4:112::/48', 'protocol', 'as112-v6'],
  ['2001:10::/28', 'protocol', 'orchid-deprecated'],
  ['2001:20::/28', 'protocol', 'orchidv2'],
  ['2001:30::/28', 'protocol', 'drone-remote-id-det'],
  ['2001:db8::/32', 'documentation', 'ipv6-documentation'],
  ['2001::/23', 'protocol', 'ietf-protocol-assignments-v6'],
  ['2002::/16', 'tunnel', '6to4'],
  ['2620:4f:8000::/48', 'protocol', 'direct-delegation-as112-v6'],
  ['3fff::/20', 'documentation', 'ipv6-documentation-expanded'],
  ['5f00::/16', 'protocol', 'srv6-sids'],
  ['fc00::/7', 'unique-local', 'ipv6-unique-local'],
  ['fe80::/10', 'link-local', 'ipv6-link-local'],
  ['ff00::/8', 'multicast', 'ipv6-multicast']
]);

const SCOPE_PRIORITY = Object.freeze({
  metadata: 100,
  loopback: 96,
  unspecified: 95,
  broadcast: 94,
  'link-local': 92,
  private: 90,
  'unique-local': 90,
  cgnat: 88,
  multicast: 80,
  reserved: 76,
  documentation: 72,
  benchmark: 68,
  protocol: 64,
  discard: 62,
  tunnel: 60,
  public: 0
});

const SCOPE_FINDING_CODE = Object.freeze({
  metadata: CODE.SCOPE_METADATA,
  loopback: CODE.SCOPE_LOOPBACK,
  unspecified: CODE.SCOPE_UNSPECIFIED,
  broadcast: CODE.SCOPE_BROADCAST,
  'link-local': CODE.SCOPE_LINK_LOCAL,
  private: CODE.SCOPE_PRIVATE,
  'unique-local': CODE.SCOPE_UNIQUE_LOCAL,
  cgnat: CODE.SCOPE_CGNAT,
  multicast: CODE.SCOPE_MULTICAST,
  reserved: CODE.SCOPE_RESERVED,
  documentation: CODE.SCOPE_DOCUMENTATION,
  benchmark: CODE.SCOPE_BENCHMARK,
  protocol: CODE.SCOPE_PROTOCOL,
  discard: CODE.SCOPE_DISCARD,
  tunnel: CODE.SCOPE_TUNNEL,
  public: CODE.SCOPE_PUBLIC
});

const TUNNEL_FINDING_CODE = Object.freeze({
  'ipv4-mapped': CODE.TUNNEL_IPV4_MAPPED,
  'ipv4-translated': CODE.TUNNEL_IPV4_TRANSLATED,
  'ipv4-compatible': CODE.TUNNEL_IPV4_COMPATIBLE,
  nat64: CODE.TUNNEL_NAT64,
  'nat64-local': CODE.TUNNEL_NAT64_LOCAL,
  '6to4': CODE.TUNNEL_6TO4,
  teredo: CODE.TUNNEL_TEREDO,
  isatap: CODE.TUNNEL_ISATAP
});

function severityForScope(scope) {
  if (scope === 'metadata') return IPCAGE_SEVERITY.CRITICAL;
  if (scope === 'loopback' || scope === 'link-local' || scope === 'unspecified' || scope === 'broadcast') return IPCAGE_SEVERITY.HIGH;
  if (scope === 'public') return IPCAGE_SEVERITY.INFO;
  return IPCAGE_SEVERITY.MEDIUM;
}

function matchesRange(parsed, range) {
  if (parsed.version !== range.version) return false;
  const bits = parsed.version === 4 ? 32 : 128;
  return networkOf(parsed.integer, bits, range.prefixLength) === range.network;
}

function matchRanges(parsed) {
  const table = parsed.version === 4 ? IPV4_SPECIAL_RANGES : IPV6_SPECIAL_RANGES;
  return table.filter((range) => matchesRange(parsed, range));
}

function publicRangeCopy(range) {
  const output = {
    cidr: range.cidr,
    name: range.name,
    scope: range.scope,
    version: range.version,
    prefixLength: range.prefixLength
  };
  if (range.providers) output.providers = range.providers.slice();
  return output;
}

function mergeRangeMatches(left, right) {
  const output = [];
  const seen = new Set();
  for (const range of left.concat(right)) {
    const key = range.version + ':' + range.cidr + ':' + range.name;
    if (!seen.has(key)) {
      seen.add(key);
      output.push(range);
    }
  }
  output.sort((a, b) => (SCOPE_PRIORITY[b.scope] - SCOPE_PRIORITY[a.scope]) || (b.prefixLength - a.prefixLength) || a.cidr.localeCompare(b.cidr));
  return output;
}

function scopeFromMatches(matches) {
  let best = 'public';
  let bestPriority = 0;
  for (const range of matches) {
    const priority = SCOPE_PRIORITY[range.scope] || 0;
    if (priority > bestPriority) {
      best = range.scope;
      bestPriority = priority;
    }
  }
  return best;
}

function invalidClassification(input, error) {
  return deepFreeze({
    input: typeof input === 'string' ? input : null,
    valid: false,
    version: null,
    effectiveVersion: null,
    canonical: null,
    scope: 'invalid',
    ranges: [],
    embeddedIpv4: null,
    isPublic: false,
    isPrivate: false,
    isMetadata: false,
    isTunnel: false,
    findings: [{
      code: error instanceof IpCageError ? error.code : CODE.INVALID_INPUT,
      severity: IPCAGE_SEVERITY.HIGH,
      message: error instanceof IpCageError ? error.reason : 'input is not a valid IP address'
    }],
    error: error instanceof IpCageError ? error.toJSON() : null
  });
}

export function classifyIp(input, options) {
  const resolved = resolveParseOptions(options, 'classifyIp');
  let parsed;
  try {
    parsed = parseIp(input, resolved);
  } catch (error) {
    return invalidClassification(input, error);
  }

  const outerMatches = matchRanges(parsed);
  const tunnel = parsed.version === 6 ? parsed.tunnel : null;
  const embeddedIpv4 = tunnel ? tunnel.embeddedIpv4 : null;
  let effectiveMatches = outerMatches;
  let effectiveVersion = parsed.version;
  if (embeddedIpv4 !== null) {
    const embeddedParsed = parseIpv4(embeddedIpv4);
    effectiveMatches = matchRanges(embeddedParsed);
    effectiveVersion = 4;
  }
  const mergedMatches = mergeRangeMatches(outerMatches, embeddedIpv4 === null ? [] : effectiveMatches);
  const scope = scopeFromMatches(effectiveMatches);
  const findings = [];

  if (tunnel) {
    findings.push(deepFreeze({
      code: TUNNEL_FINDING_CODE[tunnel.type] || CODE.SCOPE_TUNNEL,
      severity: IPCAGE_SEVERITY.HIGH,
      message: 'IPv6 transition encoding embeds an IPv4 address',
      tunnel: tunnel.type,
      embeddedIpv4
    }));
  }
  if (scope !== 'public') {
    findings.push(deepFreeze({
      code: SCOPE_FINDING_CODE[scope] || CODE.SCOPE_RESERVED,
      severity: severityForScope(scope),
      message: 'IP address is in the ' + scope + ' special-purpose scope',
      scope
    }));
  } else {
    findings.push(deepFreeze({
      code: CODE.SCOPE_PUBLIC,
      severity: IPCAGE_SEVERITY.INFO,
      message: 'IP address is globally routable public address space',
      scope
    }));
  }

  const effectiveScopes = new Set(effectiveMatches.map((range) => range.scope));
  const isPrivate = effectiveScopes.has('private') || effectiveScopes.has('unique-local');
  const isMetadata = effectiveMatches.some((range) => range.scope === 'metadata');
  return deepFreeze({
    input,
    valid: true,
    version: parsed.version,
    effectiveVersion,
    canonical: parsed.canonical,
    scope,
    ranges: mergedMatches.map(publicRangeCopy),
    embeddedIpv4,
    isPublic: scope === 'public',
    isPrivate,
    isMetadata,
    isTunnel: tunnel !== null,
    tunnel,
    findings
  });
}

export function isPublicIp(input, options) {
  return classifyIp(input, options).isPublic;
}

export function rangeNamesFor(input, options) {
  const report = classifyIp(input, options);
  return uniqueStrings(report.ranges.map((range) => range.name));
}
