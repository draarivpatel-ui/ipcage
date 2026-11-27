import { checkIp, createIpPolicy } from 'ipcage';

const policy = createIpPolicy({
  denyCidrs: ['169.254.169.254/32', 'fd00:ec2::254/128'],
  allowCidrs: ['10.20.0.0/16'],
  allowTunnels: false
});

for (const input of ['8.8.8.8', '10.20.4.5', '::ffff:10.20.4.5', '::ffff:169.254.169.254']) {
  const result = checkIp(input, policy);
  console.log(input, result.action, result.reason);
}
