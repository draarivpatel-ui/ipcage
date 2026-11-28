/* IANA special-purpose range classification and SSRF-sensitive cloud metadata classification. */

import { CODE, IpCageError, IPCAGE_SEVERITY } from './errors.mjs';
import { parseIp, resolveParseOptions } from './ip.mjs';
import { parseIpv4 } from './ipv4.mjs';
import { parseIpv6 } from './ipv6.mjs';
import { IPV4_SPECIAL_RANGE_TABLE, SCOPE_PRIORITY } from './ipv4-scopes.mjs';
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

export const IPV4_SPECIAL_RANGES = IPV4_SPECIAL_RANGE_TABLE;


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
  ['::/3', 'reserved', 'ipv6-reserved-ietf-0000'],
  ['4000::/3', 'reserved', 'ipv6-reserved-ietf-4000'],
  ['6000::/3', 'reserved', 'ipv6-reserved-ietf-6000'],
  ['8000::/3', 'reserved', 'ipv6-reserved-ietf-8000'],
  ['a000::/3', 'reserved', 'ipv6-reserved-ietf-a000'],
  ['c000::/3', 'reserved', 'ipv6-reserved-ietf-c000'],
  ['e000::/3', 'reserved', 'ipv6-reserved-ietf-e000'],
  ['fc00::/7', 'unique-local', 'ipv6-unique-local'],
  ['fe80::/10', 'link-local', 'ipv6-link-local'],
  ['ff00::/8', 'multicast', 'ipv6-multicast']
]);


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
  output.sort((a, b) => (b.prefixLength - a.prefixLength) || (SCOPE_PRIORITY[b.scope] - SCOPE_PRIORITY[a.scope]) || a.cidr.localeCompare(b.cidr));
  return output;
}

function scopeFromMatches(matches) {
  let best = 'public';
  let bestPriority = 0;
  let bestPrefixLength = -1;
  for (const range of matches) {
    const priority = SCOPE_PRIORITY[range.scope] || 0;
    if (
      range.prefixLength > bestPrefixLength ||
      (range.prefixLength === bestPrefixLength && priority > bestPriority)
    ) {
      best = range.scope;
      bestPriority = priority;
      bestPrefixLength = range.prefixLength;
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
    embeddedIpv4Candidates: [],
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
  const embeddedIpv4Candidates = tunnel ? tunnel.embeddedIpv4Candidates.slice() : [];
  const embeddedIpv4 = tunnel ? tunnel.embeddedIpv4 : null;
  let effectiveMatches = outerMatches;
  let effectiveVersion = parsed.version;
  let allEmbeddedMatches = [];
  if (embeddedIpv4Candidates.length > 0) {
    effectiveVersion = 4;
    let selectedMatches = null;
    let selectedScope = 'public';
    let selectedPriority = -1;
    for (const candidate of embeddedIpv4Candidates) {
      const candidateMatches = matchRanges(parseIpv4(candidate));
      allEmbeddedMatches = allEmbeddedMatches.concat(candidateMatches);
      const candidateScope = scopeFromMatches(candidateMatches);
      const candidatePriority = SCOPE_PRIORITY[candidateScope] || 0;
      if (candidatePriority > selectedPriority) {
        selectedMatches = candidateMatches;
        selectedScope = candidateScope;
        selectedPriority = candidatePriority;
      }
    }
    effectiveMatches = selectedMatches || [];
  }
  const mergedMatches = mergeRangeMatches(outerMatches, allEmbeddedMatches);
  const outerScope = scopeFromMatches(outerMatches);
  let scope = scopeFromMatches(effectiveMatches);
  if (embeddedIpv4Candidates.length > 0 && outerScope !== 'public' && outerScope !== 'tunnel' && (SCOPE_PRIORITY[outerScope] || 0) > (SCOPE_PRIORITY[scope] || 0)) scope = outerScope;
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

  const booleanMatches = mergedMatches;
  const effectiveScopes = new Set(booleanMatches.map((range) => range.scope));
  const isPrivate = effectiveScopes.has('private') || effectiveScopes.has('unique-local');
  const isMetadata = booleanMatches.some((range) => range.scope === 'metadata');
  return deepFreeze({
    input,
    valid: true,
    version: parsed.version,
    effectiveVersion,
    canonical: parsed.canonical,
    scope,
    ranges: mergedMatches.map(publicRangeCopy),
    embeddedIpv4,
    embeddedIpv4Candidates,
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
