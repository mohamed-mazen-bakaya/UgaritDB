const { SqlDumper } = globalThis.DBGATE_PACKAGES['dbgate-tools'];

class Dumper extends SqlDumper {
  putValue(value, dataType) {
    if (value === true || value === false) this.putRaw(value ? 'TRUE' : 'FALSE');
    else if (typeof value === 'bigint') this.putRaw(value.toString());
    else if (value && value.$decimal) this.putStringValue(value.$decimal);
    // The server takes these types as text only.
    else if (typeof value === 'number' && /decimal|numeric|date|timestamp/i.test(dataType || '')) this.putStringValue(value.toString());
    else super.putValue(value, dataType);
  }

  beginTransaction() {
    this.putCmd('^begin');
  }

  // UgaritDB has no TRUNCATE.
  truncateTable(name) {
    this.putCmd('^delete ^from %f', name);
  }

  dropIndex(ix) {
    this.putCmd('^drop ^index %i ^on %f', ix.constraintName, ix);
  }
}

module.exports = Dumper;
