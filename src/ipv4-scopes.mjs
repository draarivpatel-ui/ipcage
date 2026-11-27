/* Shared IPv4 special-purpose range data used by classification and tunnel risk ordering. */

import { parseIpv4 } from './ipv4.mjs';
import { deepFreeze, networkOf } from './utils.mjs';

export const SCOPE_PRIORITY = Object.freeze({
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

function makeIpv4Range(cidr, scope, name, extra) {
  const slash = cidr.lastIndexOf('/');
  if (slash <= 0) throw new Error('invalid internal IPv4 range ' + cidr);
  const address = cidr.slice(0, slash);
  const prefixLength = Number(cidr.slice(slash + 1));
  const parsed = parseIpv4(address);
  const network = networkOf(parsed.integer, 32, prefixLength);
  return deepFreeze({
    cidr,
    name,
    scope,
    version: 4,
    prefixLength,
    network,
    integerString: network.toString(10),
    ...(extra || {})
  });
}

export const IPV4_SPECIAL_RANGE_TABLE = deepFreeze([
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
].map((entry) => makeIpv4Range(entry[0], entry[1], entry[2], entry[3])));

function matchesIpv4Range(integer, range) {
  return networkOf(integer, 32, range.prefixLength) === range.network;
}

export function ipv4ScopeInfo(integer) {
  let best = null;
  for (const range of IPV4_SPECIAL_RANGE_TABLE) {
    if (!matchesIpv4Range(integer, range)) continue;
    const priority = SCOPE_PRIORITY[range.scope] || 0;
    if (
      best === null ||
      range.prefixLength > best.prefixLength ||
      (range.prefixLength === best.prefixLength && priority > best.priority)
    ) {
      best = { scope: range.scope, priority, prefixLength: range.prefixLength, name: range.name };
    }
  }
  if (best === null) return { scope: 'public', priority: 0, prefixLength: -1, name: null };
  return best;
}
