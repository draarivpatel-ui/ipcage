/* Fail-closed SSRF firewall policy evaluation. */

import { CODE, IpCageError } from './errors.mjs';
import { createCidrSet } from './cidr.mjs';
import { classifyIp } from './ranges.mjs';
import { SCOPE_PRIORITY } from './ipv4-scopes.mjs';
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


function scopeFromRangeCopies(ranges) {
  let best = 'public';
  let bestPriority = 0;
  let bestPrefixLength = -1;
  for (const range of ranges) {
    const priority = SCOPE_PRIORITY[range.scope] || 0;
    if (range.prefixLength > bestPrefixLength || (range.prefixLength === bestPrefixLength && priority > bestPriority)) {
      best = range.scope;
      bestPriority = priority;
      bestPrefixLength = range.prefixLength;
    }
  }
  return best;
}

function outerScopeOf(classification) {
  return scopeFromRangeCopies(classification.ranges.filter((range) => range.version === classification.version));
}

function outerTunnelGate(input, classification, policy) {
  const scope = outerScopeOf(classification);
  if (scope === 'public' || scope === 'tunnel') return { denial: null, authorization: null };
  if (scope === 'metadata' && !policy.allowMetadata) return { denial: 'scope-metadata', authorization: null };
  const outerAllowHit = policy.allowCidrSet.matchOuter(input);
  if (outerAllowHit) {
    return {
      denial: null,
      authorization: { reason: 'allow-cidr', matchedAllowCidr: outerAllowHit.cidr }
    };
  }
  if (scopeAllowedByFlag(scope, policy)) {
    return {
      denial: null,
      authorization: { reason: 'scope-' + scope, matchedAllowCidr: null }
    };
  }
  return { denial: 'scope-' + scope, authorization: null };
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

function composeTunnelAuthorization(outer, embedded) {
  if (outer === null) return embedded;
  if (embedded === null) return outer;
  return {
    reason: outer.reason + '+' + embedded.reason,
    matchedAllowCidr: outer.matchedAllowCidr === null ? embedded.matchedAllowCidr : outer.matchedAllowCidr,
    outerReason: outer.reason,
    outerMatchedAllowCidr: outer.matchedAllowCidr,
    embeddedReason: embedded.reason,
    embeddedMatchedAllowCidr: embedded.matchedAllowCidr
  };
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
    const outerGate = outerTunnelGate(input, classification, policy);
    if (outerGate.denial !== null) {
      return decision(input, true, false, outerGate.denial, classification);
    }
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
    const outcome = composeTunnelAuthorization(outerGate.authorization, firstNonPublic) || { reason: 'public', matchedAllowCidr: allowHit ? allowHit.cidr : null };
    const extra = { matchedAllowCidr: outcome.matchedAllowCidr };
    for (const key of ['outerReason', 'outerMatchedAllowCidr', 'embeddedReason', 'embeddedMatchedAllowCidr']) {
      if (Object.prototype.hasOwnProperty.call(outcome, key)) extra[key] = outcome[key];
    }
    return decision(input, true, true, outcome.reason, classification, extra);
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
