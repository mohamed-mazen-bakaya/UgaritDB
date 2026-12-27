// The UgaritDB client protocol: TLS 1.3, SCRAM-SHA-256-PLUS, and frames with a
// 12 byte header.
const crypto = require('crypto');
const net = require('net');
const tls = require('tls');

const HEADER_BYTES = 12;
const VERSION = 0x0100;
const MAX_PAYLOAD = 16 * 1024 * 1024;
const MIN_ITERATIONS = 100000;
const MAX_ITERATIONS = 1200000;
const MESSAGE = { clientFirst: 1, serverFirst: 2, clientFinal: 3, serverFinal: 4, query: 16, result: 17, error: 255 };
const STATUS = [
  'OK', 'INVALID_ARG', 'NOT_FOUND', 'ALREADY_EXISTS', 'IO', 'CORRUPTION', 'PERMISSION_DENIED', 'WRITE_BUSY',
  'STALE_SNAPSHOT', 'POISONED', 'LIMIT_EXCEEDED', 'TLS', 'STALE_GENERATION', 'KEY_MISMATCH', 'READ_ONLY',
];
const TYPES = [null, 'BIGINT', 'DOUBLE', 'TEXT', 'BLOB', 'BOOLEAN'];
const KINDS = [null, 'DATE', 'TIMESTAMP', 'GEOMETRY', 'XML']; // Of a text. From 32 on it is a DECIMAL.

class UgaritError extends Error {
  constructor(message, code = 'IO') {
    super(message);
    this.name = 'UgaritError';
    this.code = code;
  }
}

const hmac = (key, data) => crypto.createHmac('sha256', key).update(data).digest();
const damaged = () => new UgaritError('The server sent data that is not valid', 'CORRUPTION');

function decodeError(payload) {
  if (payload.length < 8) return damaged();
  const code = STATUS[payload.readUInt32BE(0)];
  if (!code || code === 'OK') return damaged();
  const length = payload.length >= 12 ? payload.readUInt32BE(8) : 0;
  if (payload.length > 8 && (payload.length < 12 || length !== payload.length - 12)) return damaged();
  // eslint-disable-next-line no-control-regex
  const text = payload.toString('utf8', 12).replace(/[\x00-\x1f\x7f]/g, ' ');
  return new UgaritError(text || 'The server refused the request', code);
}

function decodeResult(payload) {
  let at = 0;
  const take = size => {
    if (size > payload.length - at) throw damaged();
    at += size;
    return at - size;
  };
  const affectedRows = Number(payload.readBigUInt64BE(take(8)));
  const columnCount = payload.readUInt32BE(take(4));
  const rowCount = payload.readUInt32BE(take(4));
  if (columnCount > (payload.length - at) / 6 || (columnCount === 0 && rowCount > 0)) throw damaged();
  const columns = [];
  for (let i = 0; i < columnCount; i++) {
    const size = payload.readUInt32BE(take(4));
    const start = take(size);
    const type = TYPES[payload[take(1)]];
    if (!type) throw damaged();
    const kind = payload[take(1)] >> 2;
    const dataType = kind >= 32 ? 'DECIMAL' : KINDS[kind] || type;
    columns.push({ name: payload.toString('utf8', start, start + size), dataType });
  }
  if (columnCount > 0 && rowCount > (payload.length - at) / columnCount) throw damaged();
  const rows = [];
  for (let r = 0; r < rowCount; r++) {
    const row = [];
    for (let c = 0; c < columnCount; c++) {
      switch (payload[take(1)]) {
        case 0:
          row.push(null);
          break;
        case 1:
          row.push(payload[take(1)] !== 0);
          break;
        case 2: {
          const value = payload.readBigInt64BE(take(8));
          const number = Number(value);
          row.push(Number.isSafeInteger(number) ? number : value);
          break;
        }
        case 3:
          row.push(payload.readDoubleBE(take(8)));
          break;
        case 4: {
          const size = payload.readUInt32BE(take(4));
          const start = take(size);
          row.push(columns[c].dataType === 'BLOB' ? Buffer.from(payload.subarray(start, start + size)) : payload.toString('utf8', start, start + size));
          break;
        }
        default:
          throw damaged();
      }
    }
    rows.push(row);
  }
  if (at !== payload.length) throw damaged();
  return { affectedRows, columns, rows };
}

class UgaritClient {
  constructor(socket, timeout) {
    this.socket = socket;
    this.timeout = timeout;
    this.chunks = [];
    this.size = 0;
    this.waiting = null;
    this.failure = null;
    this.queue = Promise.resolve();
    socket.on('data', chunk => {
      this.chunks.push(chunk);
      this.size += chunk.length;
      if (!this.waiting) this.fail(damaged()); // Nothing was asked.
      else this.read();
    });
    socket.on('error', error => this.fail(new UgaritError(error.message)));
    socket.on('close', () => this.fail(new UgaritError('The connection was closed')));
  }

  fail(error) {
    if (!this.failure) this.failure = error;
    this.socket.destroy();
    const { waiting } = this;
    this.waiting = null;
    if (waiting) {
      clearTimeout(waiting.timer);
      waiting.reject(this.failure);
    }
  }

  read() {
    if (this.size < HEADER_BYTES) return;
    if (this.chunks[0].length < HEADER_BYTES) this.chunks = [Buffer.concat(this.chunks)];
    const header = this.chunks[0];
    const length = header.readUInt32BE(8);
    if (header.toString('latin1', 0, 4) !== 'UGWF' || header.readUInt16BE(4) !== VERSION || length > MAX_PAYLOAD) {
      this.fail(damaged());
      return;
    }
    if (this.size < HEADER_BYTES + length) return;
    const data = Buffer.concat(this.chunks);
    this.chunks = [];
    this.size = 0;
    if (data.length > HEADER_BYTES + length) {
      this.fail(damaged());
      return;
    }
    const { waiting } = this;
    this.waiting = null;
    clearTimeout(waiting.timer);
    waiting.resolve({ type: data.readUInt16BE(6), payload: data.subarray(HEADER_BYTES) });
  }

  exchange(type, payload) {
    return new Promise((resolve, reject) => {
      if (this.failure) {
        reject(this.failure);
        return;
      }
      if (payload.length > MAX_PAYLOAD) {
        reject(new UgaritError('The statement is larger than 16 MiB', 'LIMIT_EXCEEDED'));
        return;
      }
      const timer = this.timeout
        ? setTimeout(() => this.fail(new UgaritError('The server did not answer in time')), this.timeout)
        : null;
      this.waiting = { resolve, reject, timer };
      const header = Buffer.alloc(HEADER_BYTES);
      header.write('UGWF', 0, 'latin1');
      header.writeUInt16BE(VERSION, 4);
      header.writeUInt16BE(type, 6);
      header.writeUInt32BE(payload.length, 8);
      this.socket.write(Buffer.concat([header, payload]));
    });
  }

  async ask(type, text, expected) {
    const answer = await this.exchange(type, Buffer.from(text, 'utf8'));
    if (answer.type === MESSAGE.error) throw decodeError(answer.payload);
    if (answer.type !== expected) {
      this.fail(damaged());
      throw this.failure;
    }
    return answer.payload;
  }

  async login(user, password) {
    const binding = this.socket.exportKeyingMaterial(32, 'EXPORTER-Channel-Binding', Buffer.alloc(0));
    const nonce = crypto.randomBytes(18).toString('base64');
    const name = user.replace(/=/g, '=3D').replace(/,/g, '=2C');
    const gs2 = 'p=tls-exporter,,';
    const clientFirst = `n=${name},r=${nonce}`;
    const serverFirst = (await this.ask(MESSAGE.clientFirst, gs2 + clientFirst, MESSAGE.serverFirst)).toString('utf8');
    const fields = Object.fromEntries(serverFirst.split(',').map(part => [part[0], part.slice(2)]));
    const iterations = /^\d{1,8}$/.test(fields.i || '') ? Number(fields.i) : 0;
    const salt = Buffer.from(fields.s || '', 'base64');
    if (fields.m !== undefined || !fields.r || fields.r.length <= nonce.length || !fields.r.startsWith(nonce) || !salt.length) throw damaged();
    if (iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) {
      throw new UgaritError('The server asks for an unsafe or too slow password hash', 'LIMIT_EXCEEDED');
    }
    const salted = await new Promise((resolve, reject) =>
      crypto.pbkdf2(password, salt, iterations, 32, 'sha256', (error, key) => (error ? reject(error) : resolve(key)))
    );
    const clientKey = hmac(salted, 'Client Key');
    const storedKey = crypto.createHash('sha256').update(clientKey).digest();
    const withoutProof = `c=${Buffer.concat([Buffer.from(gs2), binding]).toString('base64')},r=${fields.r}`;
    const transcript = `${clientFirst},${serverFirst},${withoutProof}`;
    const signature = hmac(storedKey, transcript);
    const proof = Buffer.from(clientKey.map((byte, i) => byte ^ signature[i])).toString('base64');
    const serverFinal = (await this.ask(MESSAGE.clientFinal, `${withoutProof},p=${proof}`, MESSAGE.serverFinal)).toString('utf8');
    const expected = hmac(hmac(salted, 'Server Key'), transcript);
    const received = Buffer.from(serverFinal.startsWith('v=') ? serverFinal.slice(2) : '', 'base64');
    if (received.length !== 32 || !crypto.timingSafeEqual(received, expected)) {
      throw new UgaritError('The server could not prove that it knows the password', 'PERMISSION_DENIED');
    }
  }

  // Statements run one after another. BIGINT values that a number cannot hold
  // are returned as BigInt.
  query(sql) {
    const run = async () => {
      const payload = await this.ask(MESSAGE.query, sql, MESSAGE.result).catch(error => {
        // Another server of the cluster is the main one now. The next connection finds it.
        if (this.wantsMain && error.code === 'READ_ONLY') this.fail(error);
        throw error;
      });
      try {
        return decodeResult(payload);
      } catch (error) {
        this.fail(error);
        throw error;
      }
    };
    const result = this.queue.then(run);
    this.queue = result.catch(() => {});
    return result;
  }

  close() {
    this.fail(new UgaritError('The connection is closed'));
  }
}

async function connectOne({ host = '127.0.0.1', port = 5433, user, password, ca, cert, key, connectTimeout = 30000, queryTimeout = 0 }) {
  if (!user || !password) throw new UgaritError('The user and the password are required', 'INVALID_ARG');
  const socket = await new Promise((resolve, reject) => {
    const options = { host, port, ca, cert, key, ALPNProtocols: ['ugarit-dbms-v1'], minVersion: 'TLSv1.3', rejectUnauthorized: true };
    if (!net.isIP(host)) options.servername = host;
    const attempt = tls.connect(options);
    const timer = setTimeout(() => attempt.destroy(new Error('The server did not answer in time')), connectTimeout);
    const failed = error => {
      clearTimeout(timer);
      reject(new UgaritError(error.message, 'TLS'));
    };
    attempt.once('error', failed);
    attempt.once('secureConnect', () => {
      clearTimeout(timer);
      attempt.removeListener('error', failed);
      resolve(attempt);
    });
  });
  const client = new UgaritClient(socket, connectTimeout);
  try {
    if (socket.alpnProtocol !== 'ugarit-dbms-v1') throw new UgaritError('This is not a UgaritDB server', 'TLS');
    await client.login(user, password);
  } catch (error) {
    client.close();
    throw error;
  }
  client.timeout = queryTimeout;
  return client;
}

// "db1,db2:5434,[::1]:5435". An IPv6 address without brackets has no port.
function readServers(text, port) {
  return text.split(',').map(part => {
    const [, address, name, own] = /^(?:\[([^[\]]+)\]|([^:[\]]+|[^[\]]*:[^[\]]*:[^[\]]*?))(?::(\d{1,5}))?$/.exec(part.trim()) || [];
    const server = { host: address || name, port: own === undefined ? port : Number(own) };
    if (!server.host || server.port < 1 || server.port > 65535) throw new UgaritError(`The server ${part} is not valid`, 'INVALID_ARG');
    return server;
  });
}

// A server that does not know the question has no cluster.
async function isMain(client) {
  try {
    return (await client.query('SHOW server_role')).rows[0][0] !== 'standby';
  } catch (error) {
    if (client.failure) throw error;
    return true;
  }
}

// ca, cert and key are PEM texts. The certificate of the server is always checked.
// host can name the servers of a cluster. target says which of them: main takes
// changes and is the default for several servers, standby and prefer-standby are for
// queries, and any spreads the connections over all.
async function connect({ host = '127.0.0.1', port = 5433, target, connectTimeout = 30000, ...rest }) {
  const servers = readServers(host, port);
  const wanted = target || (servers.length > 1 ? 'main' : 'any');
  if (!['any', 'main', 'standby', 'prefer-standby'].includes(wanted)) {
    throw new UgaritError('target is main, standby, prefer-standby or any', 'INVALID_ARG');
  }
  for (let i = servers.length - 1; i > 0; i--) {
    const other = crypto.randomInt(i + 1);
    [servers[i], servers[other]] = [servers[other], servers[i]];
  }
  const end = Date.now() + connectTimeout;
  for (;;) {
    let problem = new UgaritError('No server answered in time');
    let answered = false;
    let spare = null;
    for (const [i, server] of servers.entries()) {
      // A server that does not answer leaves time for the others.
      const left = Math.floor((end - Date.now()) / (servers.length - i));
      if (left <= 0) break;
      try {
        const client = await connectOne({ ...rest, ...server, connectTimeout: left });
        const main = wanted === 'any' || (await isMain(client));
        answered = true;
        client.wantsMain = wanted === 'main';
        if (wanted === 'any' || main === client.wantsMain) {
          if (spare) spare.close();
          return client;
        }
        if (main && !spare) spare = client;
        else client.close();
      } catch (error) {
        if (error.code === 'PERMISSION_DENIED' || error.code === 'INVALID_ARG') throw error; // The same on all servers
        problem = error;
      }
    }
    if (spare && wanted === 'prefer-standby') return spare;
    if (spare) spare.close();
    if (!answered) throw problem;
    // The cluster may choose its next main server at this moment.
    if (servers.length === 1 || end - Date.now() < 200) {
      throw new UgaritError(`None of the servers is ${wanted === 'main' ? 'the main server' : 'a standby'} at this moment`, wanted === 'main' ? 'READ_ONLY' : 'NOT_FOUND');
    }
    await new Promise(resolve => setTimeout(resolve, 200));
  }
}

module.exports = { connect, UgaritError };
