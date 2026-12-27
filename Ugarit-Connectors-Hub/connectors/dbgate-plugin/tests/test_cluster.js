// The plugin's client and a cluster whose main server stops. Start it with tests/with_cluster.py.
const assert = require('assert');
const fs = require('fs');
const { connect } = require('../src/backend/client');

const env = process.env;
const open = (target, host = env.UGARIT_TEST_CLUSTER) =>
  connect({ host, target, user: env.UGARIT_TEST_USER, password: env.UGARIT_TEST_PASSWORD, ca: fs.readFileSync(env.UGARIT_TEST_CA) });
const value = async (client, sql) => (await client.query(sql)).rows[0][0];

async function main() {
  const first = await open();
  const standby = await open('standby');
  assert.strictEqual(await value(first, 'SHOW server_role'), 'main');
  assert.strictEqual(await value(standby, 'SHOW server_role'), 'standby');
  await first.query('CREATE TABLE js_cluster (id BIGINT PRIMARY KEY)');
  await first.query('INSERT INTO js_cluster VALUES (1)');
  assert.strictEqual(await value(standby, 'SELECT COUNT(*) FROM sales.orders'), 1000);
  await assert.rejects(standby.query('INSERT INTO js_cluster VALUES (2)'), error => error.code === 'READ_ONLY');
  assert.strictEqual(await value(await open('prefer-standby'), 'SHOW server_role'), 'standby');
  await assert.rejects(open('main', `${env.UGARIT_TEST_HOST}:${env.UGARIT_TEST_PORT}`), error => error.code === 'READ_ONLY');
  for (const host of ['', 'a,', 'a:0', 'a:70000', '[::1', 'a:x']) {
    // eslint-disable-next-line no-await-in-loop
    await assert.rejects(open('any', host), error => error.code === 'INVALID_ARG', host);
  }

  const killed = new Promise(resolve => process.stdin.once('data', resolve));
  console.log('KILL');
  assert.strictEqual(String(await killed).trim(), 'KILLED');
  await assert.rejects(first.query('INSERT INTO js_cluster VALUES (3)'));
  const second = await open();
  await second.query('INSERT INTO js_cluster VALUES (4)');
  assert.strictEqual(await value(second, 'SELECT CAST(SUM(id) AS BIGINT) FROM js_cluster'), 5);
  console.log('DbGate cluster test passed');
  process.exit(0);
}

main().catch(error => {
  console.error(error);
  process.exit(1);
});
