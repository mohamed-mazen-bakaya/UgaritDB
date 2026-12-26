const { driverBase } = globalThis.DBGATE_PACKAGES['dbgate-tools'];
const Dumper = require('./Dumper');

const dialect = {
  limitSelect: true,
  rangeSelect: true,
  offsetFetchRangeSyntax: false,
  stringEscapeChar: "'",
  fallbackDataType: 'TEXT',
  defaultSchemaName: 'public',
  multipleSchema: true,
  anonymousPrimaryKey: true,
  anonymousForeignKey: true,
  allowMultipleValuesInsert: true,
  createColumn: true,
  dropColumn: true,
  createColumnWithColumnKeyword: true,
  createIndex: true,
  dropIndex: true,
  disableAutoIncrement: true,
  implicitNullDeclaration: true,
  // Objects of the schema public have no schema in their names.
  quoteIdentifier: name => `"${String(name).replace(/"/g, '""')}"`,
  predefinedDataTypes: ['BIGINT', 'INTEGER', 'DOUBLE', 'DECIMAL(18,2)', 'TEXT', 'VARCHAR', 'BOOLEAN', 'DATE', 'TIMESTAMP', 'BLOB'],
};

const fields = ['server', 'port', 'user', 'password', 'isReadOnly'];

module.exports = {
  ...driverBase,
  engine: 'ugarit@dbgate-plugin-ugarit',
  title: 'UgaritDB',
  defaultPort: 5433,
  dialect,
  dumperClass: Dumper,
  databaseEngineTypes: ['sql'],
  readOnlySessions: false,
  supportsTransactions: true,
  supportedCreateDatabase: false,
  singleDatabase: true,
  showConnectionField: field => fields.includes(field),
  showConnectionTab: tab => tab === 'ssl' || tab === 'sshTunnel',
  // The server certificate is always checked, so a CA file is required.
  beforeConnectionSave: connection => ({ ...connection, useSsl: true, singleDatabase: true, defaultDatabase: 'ugarit' }),
  getQuerySplitterOptions: () => ({
    stringsBegins: ["'", '"'],
    stringsEnds: { "'": "'", '"': '"' },
    stringEscapes: { "'": "'", '"': '"' },
    allowSemicolon: true,
    noSplit: false,
    doubleDashComments: true,
    multilineComments: true,
    // Keeps the body of a procedure together. A transaction must start with BEGIN TRANSACTION.
    skipSeparatorBeginEnd: true,
  }),
  getNewObjectTemplates: () => [
    { label: 'New view', sql: 'CREATE VIEW my_view AS SELECT * FROM my_table' },
    { label: 'New procedure', sql: 'CREATE PROCEDURE my_procedure (IN p BIGINT) LANGUAGE UGARITSCRIPT AS BEGIN\n  RETURN;\nEND' },
  ],
};
