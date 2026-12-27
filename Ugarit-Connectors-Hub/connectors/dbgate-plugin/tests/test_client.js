// The plugin's client against a running server. Start it with tests/with_server.py.
const assert = require('assert');
const fs = require('fs');
const net = require('net');
const { connect } = require('../src/backend/client');

const env = process.env;
const options = {
  host: env.UGARIT_TEST_HOST,
  port: Number(env.UGARIT_TEST_PORT),
  user: env.UGARIT_TEST_USER,
  password: env.UGARIT_TEST_PASSWORD,
  ca: fs.readFileSync(env.UGARIT_TEST_CA),
};
const code = expected => error => error.code === expected;

async function main() {
  const client = await connect(options);
  await client.query('CREATE TABLE js_values (id BIGINT PRIMARY KEY, d DOUBLE, t TEXT, b BOOLEAN, m DECIMAL(10,2))');
  const text = "it's \u00e9\u{1F600}\n";
  const written = await client.query(`INSERT INTO js_values VALUES (9223372036854775807, 1e-7, '${text.replace(/'/g, "''")}', TRUE, '-12.30'), (2, NULL, '', FALSE, NULL)`);
  assert.strictEqual(written.affectedRows, 2);
  const result = await client.query('SELECT * FROM js_values ORDER BY id');
  assert.deepStrictEqual(result.rows, [
    [2, null, '', false, null],
    [9223372036854775807n, 1e-7, text, true, '-12.30'],
  ]);
  assert.deepStrictEqual(result.columns.map(column => column.dataType), ['BIGINT', 'DOUBLE', 'TEXT', 'BOOLEAN', 'DECIMAL']);

  await client.query("CREATE TABLE js_blob (id BIGINT PRIMARY KEY, b BLOB)");
  await client.query("INSERT INTO js_blob VALUES (1, X'00ff27'), (2, X''), (3, NULL)");
  const blobs = await client.query('SELECT b FROM js_blob ORDER BY id');
  assert.deepStrictEqual(blobs.rows, [[Buffer.from([0, 255, 39])], [Buffer.alloc(0)], [null]]);

  // Statements that are sent together do not mix, and an error ends only its own.
  const [one, missing, two] = await Promise.allSettled(['SELECT 1', 'SELECT * FROM js_missing', 'SELECT 2'].map(sql => client.query(sql)));
  assert.strictEqual(one.value.rows[0][0], 1);
  assert.strictEqual(missing.reason.code, 'NOT_FOUND');
  assert.strictEqual(two.value.rows[0][0], 2);

  // A result that arrives in many pieces
  const long = 'x'.repeat(3000000);
  assert.strictEqual((await client.query("SELECT repeat(repeat('x', 3000), 1000)")).rows[0][0], long);

  const pending = client.query('SELECT 1');
  client.close();
  await assert.rejects(pending);
  await assert.rejects(client.query('SELECT 1'));

  // Certificates that do not match are refused before the password is used.
  await assert.rejects(connect({ ...options, ca: undefined }), code('TLS'));
  const silent = net.createServer(() => {}).listen(0, '127.0.0.1');
  await new Promise(resolve => silent.once('listening', resolve));
  await assert.rejects(connect({ ...options, port: silent.address().port, connectTimeout: 300 }), /in time/);
  silent.close();

  // Last, because the server then delays logins from this address.
  await assert.rejects(connect({ ...options, password: 'wrong-password-1' }), code('PERMISSION_DENIED'));
  console.log('DbGate client test passed');
  process.exit(0);
}

main().catch(error => {
  console.error(error);
  process.exit(1);
});
