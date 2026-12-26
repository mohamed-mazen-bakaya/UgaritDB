const { SqlDumper } = globalThis.DBGATE_PACKAGES['dbgate-tools'];

class Dumper extends SqlDumper {
  putValue(value, dataType) {
    if (value === true || value === false) this.putRaw(value ? 'TRUE' : 'FALSE');
    else if (typeof value === 'bigint') this.putRaw(value.toString());
    else if (value instanceof Date) this.putStringValue(value.toISOString().slice(0, 19).replace('T', ' '));
    else if (value && value.$decimal) this.putStringValue(value.$decimal);
    else if (value instanceof Uint8Array) this.putByteArrayValue(value);
    // The server takes these types as text only.
    else if (typeof value === 'number' && /decimal|numeric|date|timestamp/i.test(dataType || '')) this.putStringValue(value.toString());
    else super.putValue(value, dataType);
  }

  putByteArrayValue(bytes) {
    this.putRaw(`X'${Array.from(bytes || [], byte => byte.toString(16).padStart(2, '0')).join('')}'`);
  }

  beginTransaction() {
    this.putCmd('^begin');
  }

  // UgaritDB has no TRUNCATE.
  truncateTable(name) {
    this.putCmd('^delete ^from %f', name);
  }

  // UgaritDB does not take a sort direction.
  createIndex(ix) {
    this.put(ix.isUnique ? '^create ^unique ^index %i ^on %f (' : '^create ^index %i ^on %f (', ix.constraintName, ix);
    this.putCollection(', ', ix.columns, column => this.put('%i', column.columnName));
    this.putRaw(')');
    this.endCommand();
  }

  dropIndex(ix) {
    this.putCmd('^drop ^index %i ^on %f', ix.constraintName, ix);
  }
}

module.exports = Dumper;
