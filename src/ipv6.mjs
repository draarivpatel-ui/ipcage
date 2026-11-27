/* RFC 5952 IPv6 parsing, canonicalization, and transition-mechanism unwrapping. */

import { CODE, IpCageError } from './errors.mjs';
import { ipv4IntegerToString, parseIpv4 } from './ipv4.mjs';
import { ipv4ScopeInfo } from './ipv4-scopes.mjs';
import {
  assertBoundedString,
  assertNoWhitespace,
  booleanOption,
  deepFreeze,
  extractBits,
  integerOption,
  validateOptionsObject
} from './utils.mjs';

const IPV6_DEFAULT_MAX_INPUT_LENGTH = 255;
const IPV6_OPTION_KEYS = Object.freeze(['maxInputLength', 'allowZoneIds']);
const ZONE_PATTERN = /^[A-Za-z0-9_.-]{1,32}$/u;

function resolveIpv6Options(options, caller) {
  const source = validateOptionsObject(options, IPV6_OPTION_KEYS, caller);
  return Object.freeze({
    maxInputLength: integerOption(source, 'maxInputLength', IPV6_DEFAULT_MAX_INPUT_LENGTH, 1, 4096, caller),
    allowZoneIds: booleanOption(source, 'allowZoneIds', false, caller)
  });
}

function groupsToBigInt(groups) {
  let value = 0n;
  for (const group of groups) value = (value << 16n) | BigInt(group);
  return value;
}

function bytesFromGroups(groups) {
  const bytes = [];
  for (const group of groups) {
    bytes.push((group >> 8) & 255, group & 255);
  }
  return bytes;
}

function parseHexGroup(piece, index) {
  if (piece.length === 0) {
    throw new IpCageError(CODE.IPV6_EMPTY_GROUP, 'IPv6 contains an empty group outside a compression marker', { index });
  }
  if (piece.length > 4) {
    throw new IpCageError(CODE.IPV6_GROUP_TOO_LONG, 'IPv6 groups contain at most four hexadecimal digits', { index, value: piece });
  }
  if (!/^[0-9A-Fa-f]+$/u.test(piece)) {
    throw new IpCageError(CODE.IPV6_INVALID_HEX, 'IPv6 groups must be hexadecimal digits only', { index, value: piece });
  }
  return Number.parseInt(piece, 16);
}

function parseEmbeddedIpv4(piece, index) {
  try {
    const parsed = parseIpv4(piece);
    return [Number((parsed.integer >> 16n) & 0xffffn), Number(parsed.integer & 0xffffn)];
  } catch (error) {
    throw new IpCageError(CODE.IPV6_INVALID_IPV4, 'embedded IPv4 in an IPv6 literal must be strict dotted decimal', {
      index,
      value: piece
    });
  }
}

function parseGroupList(text, atEnd) {
  if (text === '') return { groups: [], embedded: false };
  const pieces = text.split(':');
  const groups = [];
  let embedded = false;
  for (let index = 0; index < pieces.length; index += 1) {
    const piece = pieces[index];
    if (piece.includes('.')) {
      if (!atEnd || index !== pieces.length - 1 || embedded) {
        throw new IpCageError(CODE.IPV6_INVALID_IPV4, 'embedded IPv4 is only valid in the final 32 bits', { index });
      }
      groups.push(...parseEmbeddedIpv4(piece, index));
      embedded = true;
    } else {
      groups.push(parseHexGroup(piece, index));
    }
  }
  return { groups, embedded };
}

function extractRfc6052Ipv4(integer, prefixLength) {
  if (prefixLength === 96) return extractBits(integer, 96, 32);
  const u = extractBits(integer, 64, 8);
  if (u !== 0n) return null;
  if (prefixLength === 32) return extractBits(integer, 32, 32);
  if (prefixLength === 40) return (extractBits(integer, 40, 24) << 8n) | extractBits(integer, 72, 8);
  if (prefixLength === 48) return (extractBits(integer, 48, 16) << 16n) | extractBits(integer, 72, 16);
  if (prefixLength === 56) return (extractBits(integer, 56, 8) << 24n) | extractBits(integer, 72, 24);
  if (prefixLength === 64) return extractBits(integer, 72, 32);
  return null;
}

function freezeTunnel(type, embeddedInteger, extra) {
  const embeddedIpv4 = typeof embeddedInteger === 'bigint' ? ipv4IntegerToString(embeddedInteger) : null;
  return deepFreeze({
    type,
    embeddedIpv4,
    embeddedIpv4Candidates: embeddedIpv4 === null ? [] : [embeddedIpv4],
    serverIpv4: null,
    flags: null,
    port: null,
    prefixLength: null,
    ...(extra || {})
  });
}

function nat64LocalCandidates(integer) {
  const candidates = [];
  for (const prefixLength of [48, 56, 64, 96]) {
    if (extractBits(integer, 64, 8) !== 0n) continue;
    const embedded = extractRfc6052Ipv4(integer, prefixLength);
    if (embedded !== null && !candidates.some((candidate) => candidate.embedded === embedded)) {
      candidates.push({ prefixLength, embedded });
    }
  }
  const routableCandidates = candidates.filter((candidate) => ipv4ScopeInfo(candidate.embedded).scope !== 'unspecified');
  return routableCandidates.length > 0 ? routableCandidates : candidates;
}

function mostSecuritySensitiveCandidate(candidates) {
  let best = null;
  let bestPriority = -1;
  for (const candidate of candidates) {
    const priority = ipv4ScopeInfo(candidate.embedded).priority;
    if (priority > bestPriority) {
      best = candidate;
      bestPriority = priority;
    }
  }
  return best;
}

export function tunnelFromIpv6Groups(groups) {
  if (!Array.isArray(groups) || groups.length !== 8) {
    throw new IpCageError(CODE.INVALID_INPUT, 'IPv6 tunnel unwrapping requires eight groups');
  }
  const integer = groupsToBigInt(groups);
  const last32 = (BigInt(groups[6]) << 16n) | BigInt(groups[7]);

  if (groups[0] === 0 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0 && groups[4] === 0 && groups[5] === 0xffff) {
    return freezeTunnel('ipv4-mapped', last32, { prefixLength: 96 });
  }
  if (groups[0] === 0 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0 && groups[4] === 0xffff && groups[5] === 0) {
    return freezeTunnel('ipv4-translated', last32, { prefixLength: 96 });
  }
  if (groups[0] === 0 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0 && groups[4] === 0 && groups[5] === 0 && integer !== 0n && integer !== 1n) {
    return freezeTunnel('ipv4-compatible', last32, { prefixLength: 96 });
  }
  if (groups[0] === 0x0064 && groups[1] === 0xff9b && groups[2] === 0 && groups[3] === 0 && groups[4] === 0 && groups[5] === 0) {
    return freezeTunnel('nat64', last32, { prefixLength: 96 });
  }
  if (groups[0] === 0x0064 && groups[1] === 0xff9b && groups[2] === 1) {
    const candidates = nat64LocalCandidates(integer);
    const selected = mostSecuritySensitiveCandidate(candidates);
    return freezeTunnel('nat64-local', selected ? selected.embedded : null, {
      embeddedIpv4Candidates: candidates.map((candidate) => ipv4IntegerToString(candidate.embedded)),
      prefixLength: selected ? selected.prefixLength : null
    });
  }
  if (groups[0] === 0x2002) {
    const embedded = (BigInt(groups[1]) << 16n) | BigInt(groups[2]);
    return freezeTunnel('6to4', embedded, { prefixLength: 16 });
  }
  if (groups[0] === 0x2001 && groups[1] === 0) {
    const server = (BigInt(groups[2]) << 16n) | BigInt(groups[3]);
    const client = last32 ^ 0xffffffffn;
    return freezeTunnel('teredo', client, {
      prefixLength: 32,
      serverIpv4: ipv4IntegerToString(server),
      flags: groups[4],
      port: groups[5] ^ 0xffff
    });
  }
  if ((groups[4] === 0 || groups[4] === 0x0200) && groups[5] === 0x5efe) {
    return freezeTunnel('isatap', last32, { prefixLength: null });
  }
  return null;
}

function longestZeroRun(groups, eligibleCount) {
  let bestStart = -1;
  let bestLength = 0;
  let currentStart = -1;
  let currentLength = 0;
  for (let index = 0; index < eligibleCount; index += 1) {
    if (groups[index] === 0) {
      if (currentStart === -1) currentStart = index;
      currentLength += 1;
    } else {
      if (currentLength > bestLength) {
        bestStart = currentStart;
        bestLength = currentLength;
      }
      currentStart = -1;
      currentLength = 0;
    }
  }
  if (currentLength > bestLength) {
    bestStart = currentStart;
    bestLength = currentLength;
  }
  return bestLength >= 2 ? { start: bestStart, length: bestLength } : null;
}

export function canonicalizeIpv6Groups(groups, dottedEmbeddedIpv4) {
  if (!Array.isArray(groups) || groups.length !== 8) {
    throw new IpCageError(CODE.INVALID_INPUT, 'IPv6 canonicalization requires eight groups');
  }
  const useDotted = dottedEmbeddedIpv4 === true;
  const tokens = [];
  const prefixCount = useDotted ? 6 : 8;
  for (let index = 0; index < prefixCount; index += 1) tokens.push(groups[index].toString(16));
  if (useDotted) {
    const embedded = (BigInt(groups[6]) << 16n) | BigInt(groups[7]);
    tokens.push(ipv4IntegerToString(embedded));
  }
  const zeroRun = longestZeroRun(groups, prefixCount);
  if (!zeroRun) return tokens.join(':');
  const left = tokens.slice(0, zeroRun.start).join(':');
  const right = tokens.slice(zeroRun.start + zeroRun.length).join(':');
  if (left.length === 0 && right.length === 0) return '::';
  if (left.length === 0) return '::' + right;
  if (right.length === 0) return left + '::';
  return left + '::' + right;
}

function tunnelUsesDottedCanonicalForm(tunnel) {
  return tunnel !== null && (
    tunnel.type === 'ipv4-mapped' ||
    tunnel.type === 'ipv4-translated' ||
    tunnel.type === 'ipv4-compatible' ||
    tunnel.type === 'nat64'
  ) && tunnel.embeddedIpv4 !== null;
}

export function parseIpv6(input, options) {
  const resolved = resolveIpv6Options(options, 'parseIpv6');
  assertBoundedString(input, resolved.maxInputLength, 'parseIpv6');
  assertNoWhitespace(input, 'parseIpv6');

  let text = input;
  let bracketed = false;
  if (text.startsWith('[')) {
    bracketed = true;
    if (!text.endsWith(']') || text.length < 3) {
      throw new IpCageError(CODE.IPV6_BRACKETS, 'bracketed IPv6 literals must end with a closing bracket');
    }
    text = text.slice(1, -1);
    if (text.includes('[') || text.includes(']')) {
      throw new IpCageError(CODE.IPV6_BRACKETS, 'IPv6 brackets must not be nested or repeated');
    }
  } else if (text.includes('[') || text.includes(']')) {
    throw new IpCageError(CODE.IPV6_BRACKETS, 'IPv6 brackets must enclose the complete literal');
  }

  let zone = null;
  if (text.includes('%')) {
    const pieces = text.split('%');
    if (pieces.length !== 2 || pieces[1].length === 0) {
      throw new IpCageError(CODE.IPV6_ZONE_ID, 'IPv6 zone identifier is malformed');
    }
    if (!resolved.allowZoneIds) {
      throw new IpCageError(CODE.IPV6_ZONE_ID, 'IPv6 zone identifiers are rejected by default');
    }
    if (!ZONE_PATTERN.test(pieces[1])) {
      throw new IpCageError(CODE.IPV6_ZONE_ID, 'IPv6 zone identifier contains unsupported characters');
    }
    text = pieces[0];
    zone = pieces[1];
  }

  if (text.length === 0) throw new IpCageError(CODE.INVALID_IPV6, 'IPv6 literal is empty');
  const firstCompression = text.indexOf('::');
  const hasCompression = firstCompression !== -1;
  if (hasCompression && text.indexOf('::', firstCompression + 1) !== -1) {
    throw new IpCageError(CODE.IPV6_MULTIPLE_COMPRESSIONS, 'IPv6 literals may contain at most one compression marker');
  }

  let leftText = text;
  let rightText = null;
  if (hasCompression) {
    leftText = text.slice(0, firstCompression);
    rightText = text.slice(firstCompression + 2);
  }
  const left = parseGroupList(leftText, !hasCompression);
  const right = rightText === null ? { groups: [], embedded: false } : parseGroupList(rightText, true);
  if (left.embedded && rightText !== null) {
    throw new IpCageError(CODE.IPV6_INVALID_IPV4, 'embedded IPv4 must appear at the end of the IPv6 literal');
  }
  const explicit = left.groups.concat(right.groups);
  let groups;
  if (hasCompression) {
    if (explicit.length >= 8) {
      throw new IpCageError(CODE.IPV6_TOO_MANY_GROUPS, 'IPv6 compression must compress at least one group');
    }
    groups = left.groups.concat(
      Array.from({ length: 8 - explicit.length }, () => 0),
      right.groups
    );
  } else {
    if (explicit.length < 8) {
      throw new IpCageError(CODE.IPV6_TOO_FEW_GROUPS, 'uncompressed IPv6 literals require eight groups');
    }
    if (explicit.length > 8) {
      throw new IpCageError(CODE.IPV6_TOO_MANY_GROUPS, 'IPv6 literals contain at most eight groups');
    }
    groups = explicit;
  }

  const integer = groupsToBigInt(groups);
  const tunnel = tunnelFromIpv6Groups(groups);
  const canonical = canonicalizeIpv6Groups(groups, tunnelUsesDottedCanonicalForm(tunnel));
  const usesEmbeddedIpv4Notation = left.embedded || right.embedded;
  return deepFreeze({
    input,
    valid: true,
    version: 6,
    canonical,
    integer,
    integerString: integer.toString(10),
    groups,
    bytes: bytesFromGroups(groups),
    bracketed,
    zone,
    usesEmbeddedIpv4Notation,
    embeddedIpv4: tunnel ? tunnel.embeddedIpv4 : null,
    embeddedIpv4Candidates: tunnel ? tunnel.embeddedIpv4Candidates.slice() : [],
    tunnel
  });
}

export function unwrapIpv6Tunnel(input, options) {
  const parsed = typeof input === 'string' ? parseIpv6(input, options) : input;
  if (!parsed || typeof parsed !== 'object' || parsed.version !== 6) {
    throw new IpCageError(CODE.INVALID_INPUT, 'unwrapIpv6Tunnel requires an IPv6 literal or parsed IPv6 object');
  }
  return parsed.tunnel;
}
