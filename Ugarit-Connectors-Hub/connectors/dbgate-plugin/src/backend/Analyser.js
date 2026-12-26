const { DatabaseAnalyser } = globalThis.DBGATE_PACKAGES['dbgate-tools'];

// Objects without a schema belong to public.
const split = name => {
  const dot = name.indexOf('.');
  return dot < 0 ? { schemaName: 'public', pureName: name } : { schemaName: name.slice(0, dot), pureName: name.slice(dot + 1) };
};

class Analyser extends DatabaseAnalyser {
  constructor(dbhan, driver, version) {
    super(dbhan, driver, version);
  }

  async _runAnalysis() {
    const read = async sql => (await this.driver.query(this.dbhan, sql)).rows;
    const optional = async sql => {
      try {
        return await read(sql);
      } catch (error) {
        if (error.code === 'NOT_FOUND') return []; // A server from before this catalog view
        throw error;
      }
    };
    const objects = await read('SELECT table_name, table_type, storage_kind FROM information_schema.tables ORDER BY table_name');
    const columnRows = await read(
      'SELECT table_name, column_name, ordinal_position, data_type, is_nullable, column_default FROM information_schema.columns ORDER BY table_name, ordinal_position'
    );
    const keyRows = await optional(
      'SELECT table_name, constraint_name, constraint_type, column_name, ordinal_position, referenced_table_name, referenced_column_name, delete_rule ' +
        'FROM information_schema.key_column_usage'
    );
    const indexRows = await optional('SELECT table_name, index_name, column_name, ordinal_position, is_unique FROM information_schema.indexes');
    const views = await read('SELECT table_name, view_definition FROM information_schema.views');
    const routines = await read('SELECT routine_name, routine_type FROM information_schema.routines ORDER BY routine_name');

    const group = rows => {
      const out = new Map();
      for (const row of rows) {
        if (!out.has(row.table_name)) out.set(row.table_name, []);
        out.get(row.table_name).push(row);
      }
      return name => out.get(name) || [];
    };
    const columnsOf = group(columnRows);
    const keysOf = group(keyRows.sort((a, b) => a.ordinal_position - b.ordinal_position));
    const indexesOf = group(indexRows.sort((a, b) => a.ordinal_position - b.ordinal_position));
    const definitionOf = new Map(views.map(row => [row.table_name, row.view_definition]));

    const columns = name =>
      columnsOf(name).map(row => ({
        ...split(name),
        columnName: row.column_name,
        dataType: row.data_type,
        notNull: row.is_nullable === 'NO',
        defaultValue: row.column_default === null ? undefined : row.column_default,
        autoIncrement: false,
      }));
    const constraints = (name, type) => {
      const out = new Map();
      for (const row of keysOf(name).filter(item => item.constraint_type === type)) {
        if (!out.has(row.constraint_name)) out.set(row.constraint_name, { ...split(name), constraintName: row.constraint_name, columns: [], first: row });
        out.get(row.constraint_name).columns.push({ columnName: row.column_name, refColumnName: row.referenced_column_name || undefined });
      }
      return [...out.values()];
    };

    const tables = [];
    const viewList = [];
    for (const { table_name: name, table_type: type } of objects) {
      if (type === 'VIEW') {
        const query = definitionOf.get(name) || '';
        const createSql = /^\s*create\b/i.test(query) ? query : `CREATE VIEW ${name} AS ${query}`;
        viewList.push({ ...split(name), objectId: `views:${name}`, contentHash: query, createSql, columns: columns(name) });
        continue;
      }
      const [primary] = constraints(name, 'PRIMARY KEY');
      const indexes = new Map();
      for (const row of indexesOf(name)) {
        if (!indexes.has(row.index_name)) {
          indexes.set(row.index_name, { ...split(name), constraintName: row.index_name, constraintType: 'index', isUnique: row.is_unique, columns: [] });
        }
        indexes.get(row.index_name).columns.push({ columnName: row.column_name, isDescending: false });
      }
      tables.push({
        ...split(name),
        objectId: `tables:${name}`,
        columns: columns(name),
        primaryKey: primary && {
          ...split(name),
          constraintName: primary.constraintName,
          constraintType: 'primaryKey',
          columns: primary.columns.map(({ columnName }) => ({ columnName })),
        },
        foreignKeys: constraints(name, 'FOREIGN KEY').map(({ first, ...key }) => {
          const target = split(first.referenced_table_name);
          return {
            ...key,
            constraintType: 'foreignKey',
            refSchemaName: target.schemaName,
            refTableName: target.pureName,
            deleteAction: first.delete_rule === 'CASCADE' ? 'CASCADE' : undefined,
          };
        }),
        indexes: [...indexes.values()],
        uniques: [],
      });
    }
    const routineList = type =>
      routines
        .filter(row => row.routine_type === type)
        .map(row => ({ ...split(row.routine_name), objectId: `${type}:${row.routine_name}`, parameters: [] }));
    return { tables, views: viewList, procedures: routineList('PROCEDURE'), functions: routineList('FUNCTION'), triggers: [] };
  }
}

module.exports = Analyser;
