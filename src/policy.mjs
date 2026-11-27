/* Fail-closed SSRF firewall policy evaluation. */

import { CODE, IpCageError } from './errors.mjs';
import { createCidrSet } from './cidr.mjs';
import { classifyIp } from './ranges.mjs';
import { booleanOption, deepFreeze, validateOptionsObject } from './utils.mjs';

const POLICY_BOOLEAN_KEYS = Object.freeze([
  'allowPrivate',
  'allowLoopback',
  'allowLinkLocal',
  'allowCgnat',
  'allowTunnels',
  'allowMetadata',
  'allowDocumentation',
  'allowBenchmark',
  'allowMulticast',
  'allowReserved',
  'allowUnspecified',
  'allowBroadcast',
  'allowProtocol',
  'allowDiscard'
]);

const POLICY_OPTION_KEYS = Object.freeze([
  ...POLICY_BOOLEAN_KEYS,
  'allowCidrs',
  'denyCidrs',
  'rejectHostBits'
]);

function validateCidrArray(value, key) {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.some((item) => typeof item !== 'string')) {
    throw new IpCageError(CODE.INVALID_OPTIONS, 'createIpPolicy option ' + key + ' must be an array of CIDR strings');
  }
  return value.slice();
}

export function createIpPolicy(options) {
  const source = validateOptionsObject(options, POLICY_OPTION_KEYS, 'createIpPolicy');
  const flags = {};
  for (const key of POLICY_BOOLEAN_KEYS) {
    flags[key] = booleanOption(source, key, false, 'createIpPolicy');
  }
  const rejectHostBits = booleanOption(source, 'rejectHostBits', true, 'createIpPolicy');
  const allowCidrs = validateCidrArray(source.allowCidrs, 'allowCidrs');
  const denyCidrs = validateCidrArray(source.denyCidrs, 'denyCidrs');
  const allowCidrSet = createCidrSet(allowCidrs, { rejectHostBits });
  const denyCidrSet = createCidrSet(denyCidrs, { rejectHostBits });
  return deepFreeze({
    isIpCagePolicy: true,
    ...flags,
    rejectHostBits,
    allowCidrs: allowCidrSet.cidrs,
    denyCidrs: denyCidrSet.cidrs,
    allowCidrSet,
    denyCidrSet
  });
}

export const IPCAGE_DEFAULT_POLICY = createIpPolicy();

function coercePolicy(policy) {
  if (policy === undefined) return IPCAGE_DEFAULT_POLICY;
  if (policy && typeof policy === 'object' && policy.isIpCagePolicy === true) return policy;
  return createIpPolicy(policy);
}

function scopeAllowedByFlag(scope, policy) {
  switch (scope) {
    case 'private':
    case 'unique-local':
      return policy.allowPrivate;
    case 'loopback':
      return policy.allowLoopback;
    case 'link-local':
      return policy.allowLinkLocal;
    case 'cgnat':
      return policy.allowCgnat;
    case 'metadata':
      return policy.allowMetadata;
    case 'documentation':
      return policy.allowDocumentation;
    case 'benchmark':
      return policy.allowBenchmark;
    case 'multicast':
      return policy.allowMulticast;
    case 'reserved':
      return policy.allowReserved;
    case 'unspecified':
      return policy.allowUnspecified;
    case 'broadcast':
      return policy.allowBroadcast;
    case 'protocol':
      return policy.allowProtocol;
    case 'discard':
      return policy.allowDiscard;
    case 'tunnel':
      return policy.allowTunnels;
    default:
      return false;
  }
}


function evaluateEmbeddedCandidate(candidate, policy) {
  const classification = classifyIp(candidate);
  const allowHit = policy.allowCidrSet.match(candidate);
  if (classification.scope === 'metadata' && !policy.allowMetadata) {
    return { allowed: false, reason: 'scope-metadata', matchedAllowCidr: null };
  }
  if (classification.scope === 'public') {
    return { allowed: true, reason: 'public', matchedAllowCidr: allowHit ? allowHit.cidr : null };
  }
  if (allowHit) {
    return { allowed: true, reason: 'allow-cidr', matchedAllowCidr: allowHit.cidr };
  }
  if (scopeAllowedByFlag(classification.scope, policy)) {
    return { allowed: true, reason: 'scope-' + classification.scope, matchedAllowCidr: null };
  }
  return { allowed: false, reason: 'scope-' + classification.scope, matchedAllowCidr: null };
}

function decision(input, valid, allowed, reason, classification, extra) {
  return deepFreeze({
    input: typeof input === 'string' ? input : null,
    valid,
    allowed,
    action: allowed ? 'allow' : 'deny',
    reason,
    code: allowed ? null : CODE.POLICY_DENIED,
    classification,
    matchedAllowCidr: null,
    matchedDenyCidr: null,
    ...(extra || {})
  });
}

export function checkIp(input, policyInput) {
  const policy = coercePolicy(policyInput);
  const classification = classifyIp(input);
  if (!classification.valid) {
    return decision(input, false, false, 'invalid-ip', classification);
  }

  const denyHit = policy.denyCidrSet.match(input);
  if (denyHit) {
    return decision(input, true, false, 'deny-cidr', classification, { matchedDenyCidr: denyHit.cidr });
  }
  const allowHit = policy.allowCidrSet.match(input);

  if (classification.isTunnel && !policy.allowTunnels) {
    return decision(input, true, false, 'tunnel-transition', classification, { matchedDenyCidr: null });
  }
  if (classification.isTunnel) {
    const candidates = classification.embeddedIpv4Candidates;
    if (candidates.length === 0) {
      return decision(input, true, false, 'tunnel-unresolved', classification);
    }
    let firstNonPublic = null;
    for (const candidate of candidates) {
      const outcome = evaluateEmbeddedCandidate(candidate, policy);
      if (!outcome.allowed) {
        return decision(input, true, false, outcome.reason, classification);
      }
      if (outcome.reason !== 'public' && firstNonPublic === null) firstNonPublic = outcome;
    }
    const outcome = firstNonPublic || { reason: 'public', matchedAllowCidr: allowHit ? allowHit.cidr : null };
    return decision(input, true, true, outcome.reason, classification, { matchedAllowCidr: outcome.matchedAllowCidr });
  }
  if (classification.scope === 'metadata' && !policy.allowMetadata) {
    return decision(input, true, false, 'scope-metadata', classification);
  }
  if (classification.scope === 'public') {
    return decision(input, true, true, 'public', classification, { matchedAllowCidr: allowHit ? allowHit.cidr : null });
  }
  if (allowHit) {
    return decision(input, true, true, 'allow-cidr', classification, { matchedAllowCidr: allowHit.cidr });
  }
  if (scopeAllowedByFlag(classification.scope, policy)) {
    return decision(input, true, true, 'scope-' + classification.scope, classification);
  }
  return decision(input, true, false, 'scope-' + classification.scope, classification);
}

export function assertPublicIp(input, policy) {
  const report = checkIp(input, policy);
  if (!report.allowed || !report.classification.isPublic) {
    throw new IpCageError(CODE.POLICY_DENIED, 'IP address is not an allowed public address', {
      ip: typeof input === 'string' ? input : undefined,
      value: report.reason
    });
  }
  return report;
}
