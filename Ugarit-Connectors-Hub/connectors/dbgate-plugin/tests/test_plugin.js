// The built plugin with DbGate's own library, against a running server.
// Usage: node test_plugin.js <folder of dbgate-tools>, started with tests/with_server.py.
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const folder = path.resolve(process.argv[2]);
const tools = require(folder);
const { splitQuery } = require(require.resolve('dbgate-query-splitter', { paths: [folder] }));
globalThis.DBGATE_PACKAGES = { 'dbgate-tools': tools };

const dist = path.join(__dirname, '../dist');
const [driver] = require(path.join(dist, 'backend.js')).drivers;
const frontend = vm.runInThisContext(`${fs.readFileSync(path.join(dist, 'frontend.js'), 'utf8')}; plugin`);
const env = process.env;

const collect = async stream => {
  const out = [];
  for await (const row of stream) out.push(row);
  return out;
};
const find = (list, name) => list.find(item => item.pureName === name);

async function main() {
  assert.strictEqual(frontend.packageName, 'dbgate-plugin-ugarit');
  assert.strictEqual(frontend.drivers[0].engine, driver.engine);

  const settings = {
    server: env.UGARIT_TEST_HOST,
    port: env.UGARIT_TEST_PORT,
    user: env.UGARIT_TEST_USER,
    password: env.UGARIT_TEST_PASSWORD,
    ssl: { ca: fs.readFileSync(env.UGARIT_TEST_CA) },
  };
  await assert.rejects(driver.connect({ ...settings, ssl: undefined }));
  const db = await driver.connect(settings);
  assert.match((await driver.getVersion(db)).version, /UgaritDB/);

  // The splitter keeps the body of a procedure together.
  await driver.script(
    db,
    `CREATE TABLE dg_parent (id BIGINT PRIMARY KEY, name TEXT DEFAULT 'a;b');
     CREATE TABLE dg_child (a BIGINT, b TEXT, p BIGINT REFERENCES dg_parent(id) ON DELETE CASCADE, ok BOOLEAN NOT NULL,
       m DECIMAL(10,2), at TIMESTAMP, PRIMARY KEY (a, b));
     CREATE INDEX dg_child_m ON dg_child (m); -- a comment; with a semicolon
     CREATE VIEW dg_view AS SELECT id FROM dg_parent;
     CREATE PROCEDURE dg_procedure (IN p BIGINT) LANGUAGE UGARITSCRIPT AS BEGIN
       INSERT INTO dg_parent VALUES (:p, 'one');
       INSERT INTO dg_parent VALUES (2, 'two');
     END;
     CALL dg_procedure(1);
     BEGIN TRANSACTION; INSERT INTO dg_parent VALUES (3, 'three'); COMMIT;`
  );

  const full = await driver.analyseFull(db);
  const child = find(full.tables, 'dg_child');
  assert.deepStrictEqual(child.primaryKey.columns.map(column => column.columnName), ['a', 'b']);
  assert.strictEqual(child.foreignKeys[0].refTableName, 'dg_parent');
  assert.strictEqual(child.foreignKeys[0].deleteAction, 'CASCADE');
  assert.strictEqual(child.indexes[0].constraintName, 'dg_child_m');
  assert.strictEqual(child.columns.find(column => column.columnName === 'ok').notNull, true);
  assert.ok(find(full.views, 'dg_view') && find(full.procedures, 'dg_procedure'));
  assert.strictEqual((await driver.analyseSingleTable(db, { schemaName: 'public', pureName: 'dg_parent' })).columns.length, 2);
  assert.ok((await driver.listSchemas(db)).some(schema => schema.isDefault));

  // What DbGate writes for a table creates the same table again.
  const dumper = driver.createDumper();
  const copy = { ...child, pureName: 'dg_copy', indexes: child.indexes.map(index => ({ ...index, pureName: 'dg_copy', constraintName: 'dg_copy_m' })) };
  dumper.createTable(copy);
  await driver.script(db, dumper.s);
  const again = find((await driver.analyseFull(db)).tables, 'dg_copy');
  const shape = table => table.columns.map(({ columnName, dataType, notNull }) => [columnName, dataType, notNull]);
  assert.deepStrictEqual(shape(again), shape(child));
  assert.strictEqual(again.foreignKeys.length, 1);
  const change = driver.createDumper();
  change.createColumn({ ...copy, columnName: 'extra', dataType: 'BIGINT' }, []);
  change.dropColumn({ ...copy, columnName: 'extra' });
  change.dropIndex(copy.indexes[0]);
  change.dropTable(copy);
  await driver.script(db, change.s);

  // Values as the data editor writes them
  const row = driver.createDumper();
  const values = { a: { $bigint: '9223372036854775807' }, b: "it's", p: 1, ok: true, m: 12.5, at: new Date(Date.UTC(2026, 0, 2, 3, 4, 5)) };
  row.put('^insert ^into %f (%,i) ^values (', child, Object.keys(values));
  Object.entries(values).forEach(([name, value], i) => {
    if (i) row.putRaw(', ');
    row.putValue(value, child.columns.find(column => column.columnName === name).dataType);
  });
  row.put(')');
  await driver.query(db, row.s);
  const saved = (await driver.query(db, 'SELECT * FROM dg_child')).rows;
  assert.deepStrictEqual(saved, [{ a: { $bigint: '9223372036854775807' }, b: "it's", p: 1, ok: true, m: '12.50', at: '2026-01-02 03:04:05' }]);

  // Bytes, in the form that DbGate keeps them in and as a Buffer
  await driver.query(db, 'CREATE TABLE dg_blob (id BIGINT PRIMARY KEY, b BLOB)');
  const binary = driver.createDumper();
  binary.put('^insert ^into %f ^values (1, %v), (2, %v)', { pureName: 'dg_blob' }, { $binary: { base64: 'AP8n' } }, Buffer.from([0, 255, 39]));
  await driver.query(db, binary.s);
  const bytes = (await driver.query(db, 'SELECT b FROM dg_blob')).rows;
  assert.deepStrictEqual(bytes, [{ b: { $binary: { base64: 'AP8n' } } }, { b: { $binary: { base64: 'AP8n' } } }]);

  // Import, export and paging
  const name = { schemaName: 'public', pureName: 'dg_import' };
  const load = async (rows, options) => {
    const target = await driver.writeTable(db, name, options);
    const done = new Promise((resolve, reject) => target.on('finish', resolve).on('error', reject));
    target.write({ __isStreamHeader: true, columns: [{ columnName: 'id', dataType: 'BIGINT' }, { columnName: 't', dataType: 'TEXT' }] });
    rows.forEach(item => target.write(item));
    target.end();
    await done;
  };
  await load(Array.from({ length: 250 }, (_, i) => ({ id: i, t: `row ${i}` })), { createIfNotExists: true });
  await load([{ id: 1, t: null }], { truncate: true });
  const read = await collect(await driver.readQuery(db, 'SELECT * FROM dg_import'));
  assert.strictEqual(read[0].__isStreamHeader, true);
  assert.deepStrictEqual(read.slice(1), [{ id: 1, t: null }]);
  assert.deepStrictEqual(
    (await driver.loadFieldValues(db, { schemaName: 'public', pureName: 'dg_parent' }, 'name', 't')).map(item => item.value),
    ['three', 'two']
  );
  const page = await collect(
    await driver.readJsonQuery(db, {
      commandType: 'select',
      from: { name: { schemaName: 'public', pureName: 'dg_parent' } },
      columns: [{ exprType: 'column', columnName: 'id' }],
      orderBy: [{ exprType: 'column', columnName: 'id', direction: 'DESC' }],
      range: { offset: 1, limit: 1 },
    })
  );
  assert.deepStrictEqual(page.slice(1), [{ id: 2 }]);

  // The query window
  const events = [];
  const watch = sql =>
    new Promise(resolve =>
      driver.stream(db, sql, {
        recordset: columns => events.push(columns.map(column => column.columnName)),
        row: item => events.push(item),
        info: ({ severity }) => events.push(severity),
        done: resolve,
      })
    );
  await watch('SELECT 1 AS x, 2 AS x');
  await watch('SELECT * FROM no_such_table_dg');
  assert.strictEqual(new Set(events[0]).size, 2);
  assert.strictEqual(events[2], 'error');
  assert.strictEqual(splitQuery('SELECT 1; SELECT \';\'', driver.getQuerySplitterOptions()).length, 2);

  const reader = await driver.connect({ ...settings, isReadOnly: true });
  await assert.rejects(driver.query(reader, 'DELETE FROM dg_parent'));
  await driver.close(reader);
  await driver.close(db);
  console.log('DbGate plugin test passed');
}

main().catch(error => {
  console.error(error);
  process.exit(1);
});
