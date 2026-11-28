export const IPCAGE_VERSION: '1.0.0';

export interface IpCageErrorCodes {
  readonly INVALID_INPUT: 'IPCAGE_INVALID_INPUT';
  readonly INVALID_OPTIONS: 'IPCAGE_INVALID_OPTIONS';
  readonly RESOURCE_LIMIT: 'IPCAGE_RESOURCE_LIMIT';
  readonly INPUT_TOO_LONG: 'IPCAGE_INPUT_TOO_LONG';
  readonly CONTROL_CHARACTER: 'IPCAGE_CONTROL_CHARACTER';
  readonly BIDI_CONTROL: 'IPCAGE_BIDI_CONTROL';
  readonly UNPAIRED_SURROGATE: 'IPCAGE_UNPAIRED_SURROGATE';
  readonly WHITESPACE: 'IPCAGE_WHITESPACE';
  readonly INVALID_IPV4: 'IPCAGE_INVALID_IPV4';
  readonly IPV4_OCTAL: 'IPCAGE_IPV4_OCTAL';
  readonly IPV4_HEX: 'IPCAGE_IPV4_HEX';
  readonly IPV4_DECIMAL_INTEGER: 'IPCAGE_IPV4_DECIMAL_INTEGER';
  readonly IPV4_SHORTHAND: 'IPCAGE_IPV4_SHORTHAND';
  readonly IPV4_LEADING_ZERO: 'IPCAGE_IPV4_LEADING_ZERO';
  readonly IPV4_TRAILING_DOT: 'IPCAGE_IPV4_TRAILING_DOT';
  readonly IPV4_ZONE_ID: 'IPCAGE_IPV4_ZONE_ID';
  readonly IPV4_OVERFLOW: 'IPCAGE_IPV4_OVERFLOW';
  readonly INVALID_IPV6: 'IPCAGE_INVALID_IPV6';
  readonly IPV6_BRACKETS: 'IPCAGE_IPV6_BRACKETS';
  readonly IPV6_MULTIPLE_COMPRESSIONS: 'IPCAGE_IPV6_MULTIPLE_COMPRESSIONS';
  readonly IPV6_TOO_MANY_GROUPS: 'IPCAGE_IPV6_TOO_MANY_GROUPS';
  readonly IPV6_TOO_FEW_GROUPS: 'IPCAGE_IPV6_TOO_FEW_GROUPS';
  readonly IPV6_GROUP_TOO_LONG: 'IPCAGE_IPV6_GROUP_TOO_LONG';
  readonly IPV6_INVALID_HEX: 'IPCAGE_IPV6_INVALID_HEX';
  readonly IPV6_INVALID_IPV4: 'IPCAGE_IPV6_INVALID_IPV4';
  readonly IPV6_ZONE_ID: 'IPCAGE_IPV6_ZONE_ID';
  readonly IPV6_EMPTY_GROUP: 'IPCAGE_IPV6_EMPTY_GROUP';
  readonly INVALID_CIDR: 'IPCAGE_INVALID_CIDR';
  readonly CIDR_PREFIX_LENGTH: 'IPCAGE_CIDR_PREFIX_LENGTH';
  readonly CIDR_HOST_BITS: 'IPCAGE_CIDR_HOST_BITS';
  readonly CIDR_FAMILY_MISMATCH: 'IPCAGE_CIDR_FAMILY_MISMATCH';
  readonly CIDR_TOO_MANY_ENTRIES: 'IPCAGE_CIDR_TOO_MANY_ENTRIES';
  readonly POLICY_INVALID: 'IPCAGE_POLICY_INVALID';
  readonly POLICY_DENIED: 'IPCAGE_POLICY_DENIED';
  readonly HEADER_INVALID: 'IPCAGE_HEADER_INVALID';
  readonly HEADER_TOO_LONG: 'IPCAGE_HEADER_TOO_LONG';
  readonly HEADER_ENTRIES_EXCEEDED: 'IPCAGE_HEADER_ENTRIES_EXCEEDED';
  readonly TRUSTED_PROXY_INVALID: 'IPCAGE_TRUSTED_PROXY_INVALID';
  readonly CLIENT_IP_UNTRUSTED: 'IPCAGE_CLIENT_IP_UNTRUSTED';
  readonly CLIENT_IP_INVALID: 'IPCAGE_CLIENT_IP_INVALID';
  readonly SCOPE_PUBLIC: 'IPCAGE_SCOPE_PUBLIC';
  readonly SCOPE_LOOPBACK: 'IPCAGE_SCOPE_LOOPBACK';
  readonly SCOPE_PRIVATE: 'IPCAGE_SCOPE_PRIVATE';
  readonly SCOPE_LINK_LOCAL: 'IPCAGE_SCOPE_LINK_LOCAL';
  readonly SCOPE_CGNAT: 'IPCAGE_SCOPE_CGNAT';
  readonly SCOPE_METADATA: 'IPCAGE_SCOPE_METADATA';
  readonly SCOPE_UNIQUE_LOCAL: 'IPCAGE_SCOPE_UNIQUE_LOCAL';
  readonly SCOPE_MULTICAST: 'IPCAGE_SCOPE_MULTICAST';
  readonly SCOPE_BROADCAST: 'IPCAGE_SCOPE_BROADCAST';
  readonly SCOPE_RESERVED: 'IPCAGE_SCOPE_RESERVED';
  readonly SCOPE_DOCUMENTATION: 'IPCAGE_SCOPE_DOCUMENTATION';
  readonly SCOPE_BENCHMARK: 'IPCAGE_SCOPE_BENCHMARK';
  readonly SCOPE_PROTOCOL: 'IPCAGE_SCOPE_PROTOCOL';
  readonly SCOPE_UNSPECIFIED: 'IPCAGE_SCOPE_UNSPECIFIED';
  readonly SCOPE_DISCARD: 'IPCAGE_SCOPE_DISCARD';
  readonly SCOPE_TUNNEL: 'IPCAGE_SCOPE_TUNNEL';
  readonly TUNNEL_IPV4_MAPPED: 'IPCAGE_TUNNEL_IPV4_MAPPED';
  readonly TUNNEL_IPV4_TRANSLATED: 'IPCAGE_TUNNEL_IPV4_TRANSLATED';
  readonly TUNNEL_IPV4_COMPATIBLE: 'IPCAGE_TUNNEL_IPV4_COMPATIBLE';
  readonly TUNNEL_NAT64: 'IPCAGE_TUNNEL_NAT64';
  readonly TUNNEL_NAT64_LOCAL: 'IPCAGE_TUNNEL_NAT64_LOCAL';
  readonly TUNNEL_6TO4: 'IPCAGE_TUNNEL_6TO4';
  readonly TUNNEL_TEREDO: 'IPCAGE_TUNNEL_TEREDO';
  readonly TUNNEL_ISATAP: 'IPCAGE_TUNNEL_ISATAP';
}

export const IPCAGE_ERROR_CODES: IpCageErrorCodes;
export const CODE: IpCageErrorCodes;
export type IpCageErrorCode = IpCageErrorCodes[keyof IpCageErrorCodes];

export interface IpCageSeverityLevels {
  readonly CRITICAL: 'critical';
  readonly HIGH: 'high';
  readonly MEDIUM: 'medium';
  readonly LOW: 'low';
  readonly INFO: 'info';
}

export const IPCAGE_SEVERITY: IpCageSeverityLevels;
export type IpCageSeverity = IpCageSeverityLevels[keyof IpCageSeverityLevels];

export class IpCageError extends Error {
  constructor(code: IpCageErrorCode, message: string, details?: Record<string, unknown>);
  readonly name: 'IpCageError';
  readonly code: IpCageErrorCode;
  readonly reason: string;
  readonly position?: number;
  readonly index?: number;
  readonly limit?: number;
  readonly actual?: number | string;
  readonly expected?: number | string;
  readonly value?: string;
  readonly cidr?: string;
  readonly ip?: string;
  readonly header?: string;
  readonly line?: number;
  readonly column?: number;
  readonly prefixLength?: number;
  readonly version?: number;
  toJSON(): Record<string, unknown>;
}

export interface IpCageParseOptions {
  readonly maxInputLength?: number;
  readonly allowZoneIds?: boolean;
  readonly allowAmbiguousIpv4?: boolean;
}

export interface Ipv4ParseOptions {
  readonly maxInputLength?: number;
  readonly allowAmbiguousIpv4?: boolean;
}

export interface Ipv6ParseOptions {
  readonly maxInputLength?: number;
  readonly allowZoneIds?: boolean;
}

export type IpTunnelType =
  | 'ipv4-mapped'
  | 'ipv4-translated'
  | 'ipv4-compatible'
  | 'nat64'
  | 'nat64-local'
  | '6to4'
  | 'teredo'
  | 'isatap';

export interface IpTunnelInfo {
  readonly type: IpTunnelType;
  readonly embeddedIpv4: string | null;
  readonly embeddedIpv4Candidates: readonly string[];
  readonly serverIpv4: string | null;
  readonly flags: number | null;
  readonly port: number | null;
  readonly prefixLength: number | null;
}

export interface ParsedIp {
  readonly input: string;
  readonly valid: true;
  readonly version: 4 | 6;
  readonly canonical: string;
  readonly integer: bigint;
  readonly integerString: string;
  readonly bytes: readonly number[];
  readonly bracketed: boolean;
  readonly zone: string | null;
  readonly embeddedIpv4: string | null;
  readonly embeddedIpv4Candidates?: readonly string[];
  readonly tunnel: IpTunnelInfo | null;
  readonly parts?: readonly number[];
  readonly groups?: readonly number[];
  readonly usesEmbeddedIpv4Notation?: boolean;
}

export interface AmbiguousIpv4Finding {
  readonly code: IpCageErrorCode;
  readonly severity: IpCageSeverity;
  readonly message: string;
  readonly position?: number;
}

export interface AmbiguousIpv4Report {
  readonly input: string;
  readonly valid: boolean;
  readonly strictValid: boolean;
  readonly ambiguous: boolean;
  readonly canonical: string | null;
  readonly normalizedIpv4: string | null;
  readonly overflow: boolean;
  readonly forms: readonly string[];
  readonly findings: readonly AmbiguousIpv4Finding[];
}

export type IpScope =
  | 'public'
  | 'loopback'
  | 'private'
  | 'link-local'
  | 'cgnat'
  | 'metadata'
  | 'unique-local'
  | 'multicast'
  | 'broadcast'
  | 'reserved'
  | 'documentation'
  | 'benchmark'
  | 'protocol'
  | 'unspecified'
  | 'discard'
  | 'tunnel'
  | 'invalid';

export interface IpRangeMatch {
  readonly cidr: string;
  readonly name: string;
  readonly scope: IpScope;
  readonly version: 4 | 6;
  readonly prefixLength: number;
  readonly providers?: readonly string[];
}

export interface IpClassificationFinding {
  readonly code: IpCageErrorCode;
  readonly severity: IpCageSeverity;
  readonly message: string;
  readonly scope?: IpScope;
  readonly tunnel?: IpTunnelType;
  readonly embeddedIpv4?: string | null;
  readonly index?: number;
  readonly header?: string;
}

export interface IpClassificationReport {
  readonly input: string;
  readonly valid: boolean;
  readonly version: 4 | 6 | null;
  readonly effectiveVersion: 4 | 6 | null;
  readonly canonical: string | null;
  readonly scope: IpScope;
  readonly ranges: readonly IpRangeMatch[];
  readonly embeddedIpv4: string | null;
  readonly embeddedIpv4Candidates: readonly string[];
  readonly isPublic: boolean;
  readonly isPrivate: boolean;
  readonly isMetadata: boolean;
  readonly isTunnel: boolean;
  readonly tunnel?: IpTunnelInfo | null;
  readonly findings: readonly IpClassificationFinding[];
  readonly error?: Record<string, unknown> | null;
}

export interface ParsedCidr {
  readonly input: string;
  readonly valid: true;
  readonly version: 4 | 6;
  readonly prefixLength: number;
  readonly bits: number;
  readonly network: bigint;
  readonly networkString: string;
  readonly start: bigint;
  readonly end: bigint;
  readonly size: bigint;
  readonly canonical: string;
  readonly hostBitsSet: boolean;
  readonly address: ParsedIp;
}

export interface CidrOptions {
  readonly rejectHostBits?: boolean;
  readonly maxInputLength?: number;
}

export interface CidrSetOptions {
  readonly rejectHostBits?: boolean;
  readonly maxEntries?: number;
}

export interface CidrMatch {
  readonly start: bigint;
  readonly end: bigint;
  readonly prefixLength: number;
  readonly cidr: string;
  readonly version: 4 | 6;
}

export interface CidrSet {
  readonly isIpCageCidrSet: true;
  readonly size: number;
  readonly cidrs: readonly string[];
  readonly ipv4Count: number;
  readonly ipv6Count: number;
  match(input: string, options?: IpCageParseOptions): CidrMatch | null;
  matchOuter(input: string, options?: IpCageParseOptions): CidrMatch | null;
  contains(input: string, options?: IpCageParseOptions): boolean;
}

export interface IpPolicyOptions {
  readonly allowCidrs?: readonly string[];
  readonly denyCidrs?: readonly string[];
  readonly allowPrivate?: boolean;
  readonly allowLoopback?: boolean;
  readonly allowLinkLocal?: boolean;
  readonly allowCgnat?: boolean;
  readonly allowTunnels?: boolean;
  readonly allowMetadata?: boolean;
  readonly allowDocumentation?: boolean;
  readonly allowBenchmark?: boolean;
  readonly allowMulticast?: boolean;
  readonly allowReserved?: boolean;
  readonly allowUnspecified?: boolean;
  readonly allowBroadcast?: boolean;
  readonly allowProtocol?: boolean;
  readonly allowDiscard?: boolean;
  readonly rejectHostBits?: boolean;
}

export interface IpPolicy {
  readonly isIpCagePolicy: true;
  readonly allowPrivate: boolean;
  readonly allowLoopback: boolean;
  readonly allowLinkLocal: boolean;
  readonly allowCgnat: boolean;
  readonly allowTunnels: boolean;
  readonly allowMetadata: boolean;
  readonly allowDocumentation: boolean;
  readonly allowBenchmark: boolean;
  readonly allowMulticast: boolean;
  readonly allowReserved: boolean;
  readonly allowUnspecified: boolean;
  readonly allowBroadcast: boolean;
  readonly allowProtocol: boolean;
  readonly allowDiscard: boolean;
  readonly rejectHostBits: boolean;
  readonly allowCidrs: readonly string[];
  readonly denyCidrs: readonly string[];
  readonly allowCidrSet: CidrSet;
  readonly denyCidrSet: CidrSet;
}

export interface IpPolicyDecision {
  readonly input: string | null;
  readonly valid: boolean;
  readonly allowed: boolean;
  readonly action: 'allow' | 'deny';
  readonly reason: string;
  readonly code: 'IPCAGE_POLICY_DENIED' | null;
  readonly classification: IpClassificationReport;
  readonly matchedAllowCidr: string | null;
  readonly matchedDenyCidr: string | null;
  readonly outerReason?: string;
  readonly outerMatchedAllowCidr?: string | null;
  readonly embeddedReason?: string;
  readonly embeddedMatchedAllowCidr?: string | null;
}

export type HeaderInput = ReadonlyMap<string, string | readonly string[]> | readonly (readonly [string, string | readonly string[]])[] | {
  readonly [name: string]: string | readonly string[] | undefined;
};

export interface ExtractClientIpOptions {
  readonly trustedProxies?: readonly string[] | CidrSet;
  readonly remoteAddress: string;
  readonly preferForwarded?: boolean;
  readonly maxHeaderLength?: number;
  readonly maxEntries?: number;
  readonly rejectHostBits?: boolean;
}

export interface ClientIpFinding {
  readonly code: IpCageErrorCode;
  readonly severity: IpCageSeverity;
  readonly message: string;
  readonly index?: number;
  readonly header?: string;
}

export interface ClientIpReport {
  readonly ip: string | null;
  readonly canonical: string | null;
  readonly source: 'forwarded' | 'x-forwarded-for' | 'remote';
  readonly trusted: boolean;
  readonly remoteAddress: string;
  readonly chain: readonly (string | null)[];
  readonly untrustedIndex: number | null;
  readonly findings: readonly ClientIpFinding[];
}

export function detectAmbiguousIpv4(input: string): AmbiguousIpv4Report;
export function ipv4IntegerToString(integer: bigint): string;
export function parseIpv4(input: string, options?: Ipv4ParseOptions): ParsedIp;
export function canonicalizeIpv6Groups(groups: readonly number[], dottedEmbeddedIpv4?: boolean): string;
export function parseIpv6(input: string, options?: Ipv6ParseOptions): ParsedIp;
export function tunnelFromIpv6Groups(groups: readonly number[]): IpTunnelInfo | null;
export function unwrapIpv6Tunnel(input: string | ParsedIp, options?: Ipv6ParseOptions): IpTunnelInfo | null;
export function assertIp(input: string, options?: IpCageParseOptions): ParsedIp;
export function canonicalizeIp(input: string, options?: IpCageParseOptions): string;
export function ipVersion(input: string, options?: IpCageParseOptions): 4 | 6;
export function isIp(input: string, options?: IpCageParseOptions): boolean;
export function parseIp(input: string, options?: IpCageParseOptions): ParsedIp;
export function classifyIp(input: string, options?: IpCageParseOptions): IpClassificationReport;
export function isPublicIp(input: string, options?: IpCageParseOptions): boolean;
export function rangeNamesFor(input: string, options?: IpCageParseOptions): readonly string[];
export function parseCidr(input: string, options?: CidrOptions): ParsedCidr;
export function createCidrSet(cidrs: readonly string[], options?: CidrSetOptions): CidrSet;
export function createIpPolicy(options?: IpPolicyOptions): IpPolicy;
export function checkIp(input: string, policy?: IpPolicy | IpPolicyOptions): IpPolicyDecision;
export function assertPublicIp(input: string, policy?: IpPolicy | IpPolicyOptions): IpPolicyDecision;
export function extractClientIp(headers: HeaderInput, options: ExtractClientIpOptions): ClientIpReport;
export function normalizeHeaderInput(headers: HeaderInput, maxHeaderLength?: number): ReadonlyMap<string, string>;

export const IPV4_SPECIAL_RANGES: readonly IpRangeMatch[];
export const IPV6_SPECIAL_RANGES: readonly IpRangeMatch[];
export const IPCAGE_DEFAULT_POLICY: IpPolicy;

export interface IpCageApi {
  readonly IPCAGE_VERSION: typeof IPCAGE_VERSION;
  readonly IPCAGE_ERROR_CODES: IpCageErrorCodes;
  readonly IPCAGE_SEVERITY: IpCageSeverityLevels;
  readonly CODE: IpCageErrorCodes;
  readonly IpCageError: typeof IpCageError;
  readonly detectAmbiguousIpv4: typeof detectAmbiguousIpv4;
  readonly ipv4IntegerToString: typeof ipv4IntegerToString;
  readonly parseIpv4: typeof parseIpv4;
  readonly canonicalizeIpv6Groups: typeof canonicalizeIpv6Groups;
  readonly parseIpv6: typeof parseIpv6;
  readonly tunnelFromIpv6Groups: typeof tunnelFromIpv6Groups;
  readonly unwrapIpv6Tunnel: typeof unwrapIpv6Tunnel;
  readonly assertIp: typeof assertIp;
  readonly canonicalizeIp: typeof canonicalizeIp;
  readonly ipVersion: typeof ipVersion;
  readonly isIp: typeof isIp;
  readonly parseIp: typeof parseIp;
  readonly IPV4_SPECIAL_RANGES: typeof IPV4_SPECIAL_RANGES;
  readonly IPV6_SPECIAL_RANGES: typeof IPV6_SPECIAL_RANGES;
  readonly classifyIp: typeof classifyIp;
  readonly isPublicIp: typeof isPublicIp;
  readonly rangeNamesFor: typeof rangeNamesFor;
  readonly createCidrSet: typeof createCidrSet;
  readonly parseCidr: typeof parseCidr;
  readonly IPCAGE_DEFAULT_POLICY: IpPolicy;
  readonly assertPublicIp: typeof assertPublicIp;
  readonly checkIp: typeof checkIp;
  readonly createIpPolicy: typeof createIpPolicy;
  readonly extractClientIp: typeof extractClientIp;
  readonly normalizeHeaderInput: typeof normalizeHeaderInput;
}

declare const ipcage: IpCageApi;
export default ipcage;
