import { canonicalizeIp, classifyIp, detectAmbiguousIpv4, parseIp } from 'ipcage';

for (const input of ['127.0.0.1', '::ffff:127.0.0.1', '64:ff9b::a9fe:a9fe']) {
  const parsed = parseIp(input);
  console.log(input, 'canonical', parsed.canonical, 'tunnel', parsed.tunnel?.type || 'none');
}

console.log('metadata scope', classifyIp('169.254.169.254').scope);
console.log('ambiguous diagnostic', detectAmbiguousIpv4('0177.0.0.1'));
console.log('canonical', canonicalizeIp('[2001:0DB8:0000:0000:0000:0000:0000:0001]'));
