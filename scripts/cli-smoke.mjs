import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const cli = path.join(root, 'bin', 'ipcage.mjs');

function run(args, input = '') {
  return spawnSync(process.execPath, [cli, ...args], { cwd: root, input, encoding: 'utf8', timeout: 10000 });
}

assert.equal(run(['--version']).stdout.trim(), 'ipcage 1.0.0');
assert.equal(run(['check', '8.8.8.8']).status, 0);
assert.equal(run(['check', '127.0.0.1']).status, 1);
assert.equal(run(['check', '::ffff:169.254.169.254']).status, 1);
assert.equal(run(['match', '::ffff:127.0.0.1', '127.0.0.0/8']).status, 0);
assert.equal(JSON.parse(run(['classify', '64:ff9b::a9fe:a9fe', '--json']).stdout).isMetadata, true);
process.stdout.write('ipcage CLI smoke passed\n');
