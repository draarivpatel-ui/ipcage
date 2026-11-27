import ipcage, {
  checkIp,
  classifyIp,
  createCidrSet,
  createIpPolicy,
  detectAmbiguousIpv4,
  extractClientIp,
  isPublicIp,
  parseCidr,
  parseIp
} from '../types/index.js';

const parsed = parseIp('::ffff:127.0.0.1');
const integerValue: bigint = parsed.integer;
const canonicalText: string = parsed.canonical;
void integerValue;
void canonicalText;

const classification = classifyIp('169.254.169.254');
if (classification.isMetadata) {
  const scope: string = classification.scope;
  void scope;
}

const ambiguity = detectAmbiguousIpv4('0177.0.0.1');
const normalized: string | null = ambiguity.normalizedIpv4;
void normalized;

const cidr = parseCidr('127.0.0.0/8');
const cidrSize: bigint = cidr.size;
void cidrSize;

const set = createCidrSet(['127.0.0.0/8']);
const matched: boolean = set.contains('::ffff:127.0.0.1');
void matched;

const policy = createIpPolicy({ allowPrivate: false, denyCidrs: ['169.254.169.254/32'] });
const decision = checkIp('8.8.8.8', policy);
const allowed: boolean = decision.allowed;
void allowed;

const client = extractClientIp(
  { 'x-forwarded-for': '198.51.100.1, 10.0.0.1' },
  { remoteAddress: '10.0.0.2', trustedProxies: ['10.0.0.0/8'] }
);
const clientIp: string | null = client.ip;
void clientIp;

const publicAnswer: boolean = isPublicIp('8.8.8.8');
void publicAnswer;
void ipcage.IPCAGE_VERSION;

// @ts-expect-error unknown policy options are rejected by the strict declaration types
createIpPolicy({ noSuchOption: true });

// @ts-expect-error parse options do not accept strings for boolean fields
parseIp('127.0.0.1', { allowZoneIds: 'yes' });
