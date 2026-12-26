// Joins the sources into the two files that DbGate loads. Needs only Node.
const fs = require('fs');
const path = require('path');

const source = path.join(__dirname, 'src');

function bundle(entry, head, tail) {
  const modules = new Map();
  const add = file => {
    if (modules.has(file)) return;
    modules.set(file, '');
    const text = fs.readFileSync(file, 'utf8').replace(/require\('(\.[^']+)'\)/g, (_, name) => {
      const target = require.resolve(path.resolve(path.dirname(file), name));
      add(target);
      return `load(${JSON.stringify(path.relative(source, target).replace(/\\/g, '/'))})`;
    });
    modules.set(file, text);
  };
  add(entry);
  const parts = [...modules].map(
    ([file, text]) => `${JSON.stringify(path.relative(source, file).replace(/\\/g, '/'))}: (module, load) => {\n${text}}`
  );
  const first = JSON.stringify(path.relative(source, entry).replace(/\\/g, '/'));
  return `${head}(() => {
const sources = {
${parts.join(',\n')}
};
const loaded = {};
const load = name => {
  if (!loaded[name]) {
    loaded[name] = { exports: {} };
    sources[name](loaded[name], load);
  }
  return loaded[name].exports;
};
return load(${first});
})()${tail};\n`;
}

const out = path.join(__dirname, 'dist');
fs.mkdirSync(out, { recursive: true });
fs.writeFileSync(path.join(out, 'backend.js'), bundle(path.join(source, 'backend/index.js'), 'module.exports = ', ''));
fs.writeFileSync(path.join(out, 'frontend.js'), bundle(path.join(source, 'frontend/index.js'), 'var plugin = ', ''));
