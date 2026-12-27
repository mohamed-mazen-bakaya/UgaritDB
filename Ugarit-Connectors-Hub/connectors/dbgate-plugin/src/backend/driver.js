const stream = require('stream');
const { createBulkInsertStreamBase, makeUniqueColumnNames } = globalThis.DBGATE_PACKAGES['dbgate-tools'];
const base = require('../frontend/driver');
const Analyser = require('./Analyser');
const { connect, UgaritError } = require('./client');

const columnsOf = result => {
  const columns = result.columns.map(({ name, dataType }) => ({ columnName: name, dataType }));
  makeUniqueColumnNames(columns);
  return columns;
};

// Numbers that JavaScript cannot hold are passed on as text, and bytes as base64.
const cell = value => {
  if (typeof value === 'bigint') return { $bigint: value.toString() };
  return Buffer.isBuffer(value) ? { $binary: { base64: value.toString('base64') } } : value;
};
const rowsOf = (result, columns) => result.rows.map(row => Object.fromEntries(row.map((value, i) => [columns[i].columnName, cell(value)])));

const word = sql => {
  const [, first = ''] = /^(?:\s|--[^\r\n]*|\/\*[\s\S]*?\*\/)*([a-z]+)/i.exec(sql) || [];
  return first.toLowerCase();
};
const reading = new Set(['select', 'with', 'show', 'explain']);

const run = (dbhan, sql) => {
  if (dbhan.isReadOnly && !reading.has(word(sql))) {
    return Promise.reject(new UgaritError('The connection is read only', 'PERMISSION_DENIED'));
  }
  return dbhan.client.query(sql);
};

module.exports = {
  ...base,
  analyserClass: Analyser,

  async connect({ conid, server, port, user, password, ssl, database, isReadOnly }) {
    if (!ssl || !ssl.ca) throw new UgaritError('Choose the CA certificate of the server on the SSL tab', 'TLS');
    if (ssl.password) throw new UgaritError('Client keys with a password are not supported', 'TLS');
    const client = await connect({
      host: server || '127.0.0.1',
      port: Number(port) || base.defaultPort,
      // The field for the server can name the servers of a cluster. Reading goes to a standby.
      target: isReadOnly && String(server).includes(',') ? 'prefer-standby' : undefined,
      user,
      password,
      ca: ssl.ca,
      cert: ssl.cert,
      key: ssl.key,
    });
    return { client, conid, database, isReadOnly: !!isReadOnly };
  },

  async close(dbhan) {
    dbhan.client.close();
  },

  async query(dbhan, sql) {
    if (sql == null || !sql.trim()) return { rows: [], columns: [] };
    const result = await run(dbhan, sql);
    const columns = columnsOf(result);
    return { rows: rowsOf(result, columns), columns, rowsAffected: result.affectedRows };
  },

  // The import of DbGate empties a table with this statement, which UgaritDB does not have.
  script(dbhan, sql, options) {
    return base.script.call(this, dbhan, sql.replace(/^TRUNCATE TABLE (?="[^;]*$)/, 'DELETE FROM '), options);
  },

  // The values of a column for the filter. With DISTINCT, UgaritDB sorts only by names of the result.
  async loadFieldValues(dbhan, name, columnName, search) {
    const dumper = this.createDumper();
    dumper.put('^select ^distinct %i ^as %i ^from %f', columnName, 'value', name);
    (search || '')
      .split(' ')
      .filter(Boolean)
      .forEach((token, i) => dumper.put(i ? ' ^and %i ^like %v' : ' ^where %i ^like %v', columnName, `%${token}%`));
    dumper.put(' ^order ^by %i ^limit 100', 'value');
    return (await this.query(dbhan, dumper.s)).rows;
  },

  async stream(dbhan, sql, options) {
    const info = (message, severity, more) => options.info({ message, time: new Date(), severity, ...more });
    try {
      const result = await run(dbhan, sql);
      if (result.columns.length) {
        const columns = columnsOf(result);
        options.recordset(columns, { engine: base.engine });
        for (const row of rowsOf(result, columns)) options.row(row);
      } else {
        info(`${result.affectedRows} rows affected`, 'info', { rowsAffected: result.affectedRows });
      }
    } catch (error) {
      info(error.message, 'error');
    }
    options.done();
  },

  async readQuery(dbhan, sql, structure) {
    const result = await run(dbhan, sql);
    const columns = columnsOf(result);
    const header = { __isStreamHeader: true, engine: base.engine, ...(structure || { columns }) };
    return stream.Readable.from([header, ...rowsOf(result, columns)], { objectMode: true }).pipe(
      new stream.PassThrough({ objectMode: true, highWaterMark: 100 })
    );
  },

  async writeTable(dbhan, name, options) {
    return createBulkInsertStreamBase(this, stream, dbhan, name, options);
  },

  async getVersion(dbhan) {
    const { rows } = await dbhan.client.query('SELECT version()');
    return { version: rows[0][0], versionText: rows[0][0] };
  },

  async listDatabases() {
    return [{ name: 'ugarit' }];
  },

  async listSchemas(dbhan) {
    const { rows } = await dbhan.client.query('SELECT schema_name FROM information_schema.schemata ORDER BY schema_name');
    return rows.map(([schemaName]) => ({ objectId: schemaName, schemaName, isDefault: schemaName === 'public' }));
  },
};
