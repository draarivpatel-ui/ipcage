/*
 * ipcage core public API.
 * Pure, deterministic, offline IP parsing and SSRF policy evaluation.
 */

import { CODE, IPCAGE_ERROR_CODES, IPCAGE_SEVERITY, IpCageError } from './errors.mjs';
import { detectAmbiguousIpv4, ipv4IntegerToString, parseIpv4 } from './ipv4.mjs';
import { canonicalizeIpv6Groups, parseIpv6, tunnelFromIpv6Groups, unwrapIpv6Tunnel } from './ipv6.mjs';
import { assertIp, canonicalizeIp, ipVersion, isIp, parseIp } from './ip.mjs';
import { IPV4_SPECIAL_RANGES, IPV6_SPECIAL_RANGES, classifyIp, isPublicIp, rangeNamesFor } from './ranges.mjs';
import { createCidrSet, parseCidr } from './cidr.mjs';
import { IPCAGE_DEFAULT_POLICY, assertPublicIp, checkIp, createIpPolicy } from './policy.mjs';
import { extractClientIp, normalizeHeaderInput } from './headers.mjs';

export const IPCAGE_VERSION = '1.0.0';

const ipcage = Object.freeze({
  IPCAGE_VERSION,
  IPCAGE_ERROR_CODES,
  IPCAGE_SEVERITY,
  CODE,
  IpCageError,
  detectAmbiguousIpv4,
  ipv4IntegerToString,
  parseIpv4,
  canonicalizeIpv6Groups,
  parseIpv6,
  tunnelFromIpv6Groups,
  unwrapIpv6Tunnel,
  assertIp,
  canonicalizeIp,
  ipVersion,
  isIp,
  parseIp,
  IPV4_SPECIAL_RANGES,
  IPV6_SPECIAL_RANGES,
  classifyIp,
  isPublicIp,
  rangeNamesFor,
  createCidrSet,
  parseCidr,
  IPCAGE_DEFAULT_POLICY,
  assertPublicIp,
  checkIp,
  createIpPolicy,
  extractClientIp,
  normalizeHeaderInput
});

export {
  CODE,
  IPCAGE_ERROR_CODES,
  IPCAGE_SEVERITY,
  IpCageError,
  detectAmbiguousIpv4,
  ipv4IntegerToString,
  parseIpv4,
  canonicalizeIpv6Groups,
  parseIpv6,
  tunnelFromIpv6Groups,
  unwrapIpv6Tunnel,
  assertIp,
  canonicalizeIp,
  ipVersion,
  isIp,
  parseIp,
  IPV4_SPECIAL_RANGES,
  IPV6_SPECIAL_RANGES,
  classifyIp,
  isPublicIp,
  rangeNamesFor,
  createCidrSet,
  parseCidr,
  IPCAGE_DEFAULT_POLICY,
  assertPublicIp,
  checkIp,
  createIpPolicy,
  extractClientIp,
  normalizeHeaderInput
};

export default ipcage;
