/* Immutable CIDR objects and interval-backed CIDR set matching. */

import { CODE, IpCageError } from './errors.mjs';
import { parseIp } from './ip.mjs';
import { canonicalizeIpv6Groups } from './ipv6.mjs';
import {
  booleanOption,
  compareBigInt,
  deepFreeze,
  integerOption,
  networkOf,
  validateOptionsObject
} from './utils.mjs';

const CIDR_OPTION_KEYS = Object.freeze(['rejectHostBits', 'maxInputLength']);
const IPV4_MAPPED_START = 0xffffn << 32n;
const IPV4_MAPPED_END = IPV4_MAPPED_START + 0xffffffffn;

const CIDR_SET_OPTION_KEYS = Object.freeze(['rejectHostBits', 'maxEntries']);

function resolveCidrOptions(options, caller) {
  const source = validateOptionsObject(options, CIDR_OPTION_KEYS, caller);
  return Object.freeze({
    rejectHostBits: booleanOption(source, 'rejectHostBits', true, caller),
    maxInputLength: integerOption(source, 'maxInputLength', 255, 1, 4096, caller)
  });
}

function resolveCidrSetOptions(options, caller) {
  const source = validateOptionsObject(options, CIDR_SET_OPTION_KEYS, caller);
  return Object.freeze({
    rejectHostBits: booleanOption(source, 'rejectHostBits', true, caller),
    maxEntries: integerOption(source, 'maxEntries', 4096, 1, 100000, caller)
  });
}

export function parseCidr(input, options) {
  const resolved = resolveCidrOptions(options, 'parseCidr');
  if (typeof input !== 'string') {
    throw new IpCageError(CODE.INVALID_INPUT, 'parseCidr input must be a string');
  }
  if (input.length === 0 || input.length > resolved.maxInputLength) {
    throw new IpCageError(CODE.INVALID_CIDR, 'CIDR input is empty or exceeds the configured length limit', {
      limit: resolved.maxInputLength,
      actual: input.length
    });
  }
  const slashCount = input.split('/').length - 1;
  if (slashCount !== 1) {
    throw new IpCageError(CODE.INVALID_CIDR, 'CIDR input requires exactly one slash');
  }
  const slash = input.indexOf('/');
  const addressText = input.slice(0, slash);
  const prefixText = input.slice(slash + 1);
  if (!/^[0-9]+$/u.test(prefixText) || (prefixText.length > 1 && prefixText.startsWith('0'))) {
    throw new IpCageError(CODE.CIDR_PREFIX_LENGTH, 'CIDR prefix length must be canonical decimal digits', { value: prefixText });
  }
  const parsed = parseIp(addressText, { maxInputLength: resolved.maxInputLength });
  const bits = parsed.version === 4 ? 32 : 128;
  const prefixLength = Number(prefixText);
  if (prefixLength > bits) {
    throw new IpCageError(CODE.CIDR_PREFIX_LENGTH, 'CIDR prefix length exceeds the address family size', {
      prefixLength,
      limit: bits,
      version: parsed.version
    });
  }
  const network = networkOf(parsed.integer, bits, prefixLength);
  const hostBitsSet = parsed.integer !== network;
  if (hostBitsSet && resolved.rejectHostBits) {
    throw new IpCageError(CODE.CIDR_HOST_BITS, 'CIDR network address has host bits set', {
      cidr: input,
      ip: parsed.canonical
    });
  }
  const size = 1n << BigInt(bits - prefixLength);
  const end = network + size - 1n;
  const canonicalAddress = parsed.version === 4
    ? [24, 16, 8, 0].map((shift) => Number((network >> BigInt(shift)) & 255n)).join('.')
    : null;
  let canonicalIp = canonicalAddress;
  if (parsed.version === 6) {
    const groups = [];
    for (let index = 0; index < 8; index += 1) {
      groups.push(Number((network >> BigInt((7 - index) * 16)) & 0xffffn));
    }
    canonicalIp = canonicalizeIpv6Groups(groups, false);
  }
  return deepFreeze({
    input,
    valid: true,
    version: parsed.version,
    prefixLength,
    bits,
    network,
    networkString: network.toString(10),
    start: network,
    end,
    size,
    canonical: canonicalIp + '/' + String(prefixLength),
    hostBitsSet,
    address: parsed
  });
}


function intervalFromCidr(entry) {
  return {
    start: entry.start,
    end: entry.end,
    prefixLength: entry.prefixLength,
    cidr: entry.canonical,
    version: entry.version
  };
}

function mergeIntervals(entries) {
  const sorted = entries.slice().sort((a, b) => compareBigInt(a.start, b.start) || compareBigInt(a.end, b.end));
  const merged = [];
  for (const item of sorted) {
    const last = merged[merged.length - 1];
    if (last && item.start <= last.end + 1n) {
      if (item.end > last.end) last.end = item.end;
    } else {
      merged.push({ start: item.start, end: item.end });
    }
  }
  return deepFreeze(merged);
}

function binaryIntervalHit(intervals, value) {
  if (intervals.length === 0) return false;
  let low = 0;
  let high = intervals.length - 1;
  let candidate = -1;
  while (low <= high) {
    const middle = Math.floor((low + high) / 2);
    if (intervals[middle].start <= value) {
      candidate = middle;
      low = middle + 1;
    } else {
      high = middle - 1;
    }
  }
  return candidate !== -1 && value <= intervals[candidate].end;
}

function bestMatch(entries, value) {
  let best = null;
  for (const entry of entries) {
    if (entry.start <= value && value <= entry.end) {
      if (
        !best ||
        entry.prefixLength > best.prefixLength ||
        (entry.prefixLength === best.prefixLength && entry.version !== best.version && entry.version === 4) ||
        (entry.prefixLength === best.prefixLength && entry.version === best.version && entry.cidr < best.cidr)
      ) {
        best = entry;
      }
    }
  }
  return best;
}

function mappedIpv4Entries(ipv6Entries) {
  const output = [];
  for (const entry of ipv6Entries) {
    if (entry.start <= IPV4_MAPPED_START && entry.end >= IPV4_MAPPED_END) {
      output.push({ start: 0n, end: 0xffffffffn, prefixLength: 0, cidr: entry.cidr, version: 6 });
    } else if (entry.start >= IPV4_MAPPED_START && entry.end <= IPV4_MAPPED_END) {
      output.push({
        start: entry.start - IPV4_MAPPED_START,
        end: entry.end - IPV4_MAPPED_START,
        prefixLength: Math.max(0, entry.prefixLength - 96),
        cidr: entry.cidr,
        version: 6
      });
    }
  }
  return output;
}

function summarizeEntries(entries, family) {
  return entries.map((entry) => intervalFromCidr(entry));
}

export function createCidrSet(cidrs, options) {
  const resolved = resolveCidrSetOptions(options, 'createCidrSet');
  if (!Array.isArray(cidrs)) {
    throw new IpCageError(CODE.INVALID_INPUT, 'createCidrSet requires an array of CIDR strings');
  }
  if (cidrs.length > resolved.maxEntries) {
    throw new IpCageError(CODE.CIDR_TOO_MANY_ENTRIES, 'CIDR set exceeds the configured entry limit', {
      limit: resolved.maxEntries,
      actual: cidrs.length
    });
  }
  const parsedEntries = [];
  const seen = new Set();
  for (let index = 0; index < cidrs.length; index += 1) {
    let entry;
    try {
      entry = parseCidr(cidrs[index], { rejectHostBits: resolved.rejectHostBits });
    } catch (error) {
      if (error instanceof IpCageError) {
        throw new IpCageError(error.code, 'CIDR entry ' + index + ': ' + error.reason, { index, cidr: String(cidrs[index]) });
      }
      throw error;
    }
    if (!seen.has(entry.canonical)) {
      seen.add(entry.canonical);
      parsedEntries.push(entry);
    }
  }

  const ipv4Entries = summarizeEntries(parsedEntries.filter((entry) => entry.version === 4), 4);
  const ipv6Entries = summarizeEntries(parsedEntries.filter((entry) => entry.version === 6), 6);
  const logicalIpv4Entries = ipv4Entries.concat(mappedIpv4Entries(ipv6Entries));
  const logicalIpv4Intervals = mergeIntervals(logicalIpv4Entries);
  const ipv6Intervals = mergeIntervals(ipv6Entries);
  const canonicalCidrs = parsedEntries.map((entry) => entry.canonical);

  function matchParsed(parsed, includeEmbedded) {
    let embeddedHit = null;
    if (includeEmbedded && parsed.version === 6 && parsed.tunnel && parsed.tunnel.embeddedIpv4Candidates.length > 0) {
      const embeddedHits = [];
      for (const candidate of parsed.tunnel.embeddedIpv4Candidates) {
        const embedded = parseIp(candidate);
        if (binaryIntervalHit(logicalIpv4Intervals, embedded.integer)) {
          const hit = bestMatch(logicalIpv4Entries, embedded.integer);
          if (hit) embeddedHits.push(hit);
        }
      }
      for (const hit of embeddedHits) {
        if (!embeddedHit || hit.prefixLength > embeddedHit.prefixLength || (hit.prefixLength === embeddedHit.prefixLength && hit.cidr < embeddedHit.cidr)) embeddedHit = hit;
      }
    }
    if (embeddedHit) return deepFreeze({ ...embeddedHit });
    const familyEntries = parsed.version === 4 ? logicalIpv4Entries : ipv6Entries;
    const familyIntervals = parsed.version === 4 ? logicalIpv4Intervals : ipv6Intervals;
    if (!binaryIntervalHit(familyIntervals, parsed.integer)) return null;
    const hit = bestMatch(familyEntries, parsed.integer);
    return hit ? deepFreeze({ ...hit }) : null;
  }

  function parseForMatch(input, parseOptions) {
    try {
      return parseIp(input, parseOptions);
    } catch {
      return null;
    }
  }

  function match(input, parseOptions) {
    const parsed = parseForMatch(input, parseOptions);
    return parsed === null ? null : matchParsed(parsed, true);
  }

  function matchOuter(input, parseOptions) {
    const parsed = parseForMatch(input, parseOptions);
    return parsed === null ? null : matchParsed(parsed, false);
  }

  function contains(input, parseOptions) {
    return match(input, parseOptions) !== null;
  }

  return deepFreeze({
    isIpCageCidrSet: true,
    size: canonicalCidrs.length,
    cidrs: canonicalCidrs,
    ipv4Count: ipv4Entries.length,
    ipv6Count: ipv6Entries.length,
    match,
    matchOuter,
    contains
  });
}
