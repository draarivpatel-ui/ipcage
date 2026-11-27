import { extractClientIp } from 'ipcage';

const result = extractClientIp(
  {
    forwarded: 'for=198.51.100.7;proto=https, for="[2001:db8::10]", for=10.0.0.3',
    'x-forwarded-for': '203.0.113.9, 10.0.0.3'
  },
  {
    remoteAddress: '10.0.0.2',
    trustedProxies: ['10.0.0.0/8'],
    preferForwarded: false
  }
);

console.log(result);
