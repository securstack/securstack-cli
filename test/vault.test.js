import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { test } from 'node:test';

const base = '/api/v1/vault/collections';
const secret = 'fixture $HOME "ç"\nsecond line\n';

async function fixture(t, keys = ['DB_PASSWORD']) {
  const requests = [];
  const server = createServer(async (req, res) => {
    let raw = '';
    for await (const chunk of req) raw += chunk;
    const body = raw && JSON.parse(raw);
    const path = req.url.slice(base.length);
    requests.push({ method: req.method, path, body });
    const send = (data, status = 200) => {
      res.writeHead(status, { 'content-type': 'application/json' });
      res.end(JSON.stringify(data));
    };
    const admin = path.startsWith('/c/grants') || req.method === 'PATCH';
    const auth = admin ? 'Bearer fixture-user' : 'Bearer fixture';
    if (!req.url.startsWith(base) || req.headers.authorization !== auth ||
        req.headers['x-tenant-id'] !== 'tenant') return send({}, 401);
    const item = { id: 'id', key: keys[0], version: 2, metadata: { hidden: secret }, value: secret };
    if ((!path && req.method === 'POST') || (path === '/c' && req.method === 'PATCH')) {
      return send({ id: 'c', ...body, externalToken: secret });
    }
    if (path === '/c/grants') {
      if (req.method === 'POST') return send({ _id: 'g', collectionId: 'c', ...body, internal: secret });
      return send({ data: [{ id: 'g', collectionId: 'c' }, { id: 'p', collectionId: '*', pathPrefix: 'apps' }] });
    }
    if (path === '/c/grants/g' && req.method === 'DELETE') return send({ deleted: true });
    if (!path) return send({ data: [{ id: 'c', name: 'Demo' }] });
    if (path === '/c/items') return send(req.method === 'POST' ? item : { data: keys.map(key => ({ ...item, key })) });
    if (path === '/c/items/DB_PASSWORD/reveal') return send({ item, value: secret });
    if (path === '/c/items/DB_PASSWORD/versions') return send({ data: [item] });
    if (path === '/c/items/DB_PASSWORD/restore') return send(item);
    if (path === '/c/items/DB_PASSWORD' && req.method === 'DELETE') return send({ deleted: true });
    send({ message: secret }, 403);
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => server.close());
  async function cli(args, input = '', collection = 'c', session = false) {
    const env = { ...process.env, SECURSTACK_API_KEY: 'fixture', SECURSTACK_TENANT_ID: 'tenant',
      SECURSTACK_API_URL: `http://127.0.0.1:${server.address().port}/api`, SECURSTACK_VAULT_COLLECTION: collection };
    if (session) env.SECURSTACK_VAULT_USER_TOKEN = 'fixture-user';
    else delete env.SECURSTACK_VAULT_USER_TOKEN;
    if (!collection) delete env.SECURSTACK_VAULT_COLLECTION;
    const proc = spawn(process.execPath, ['bin/securstack.js', 'vault', ...args], { env });
    let out = '', err = '';
    proc.stdout.on('data', chunk => { out += chunk; });
    proc.stderr.on('data', chunk => { err += chunk; });
    proc.stdin.end(input);
    const [code] = await once(proc, 'close');
    assert.doesNotMatch(err, /fixture/);
    if (args[0] !== 'get') assert.doesNotMatch(out, /fixture/);
    return { code, out, err };
  }
  return { cli, requests };
}

test('Vault selects the sole collection and limits output to metadata', async t => {
  const { cli, requests } = await fixture(t);
  assert.equal(JSON.parse((await cli(['collections'])).out)[0].id, 'c');
  assert.equal(JSON.parse((await cli(['list'], '', null)).out)[0].key, 'DB_PASSWORD');
  assert.deepEqual(requests.map(r => r.path), ['', '', '/c/items']);
});

test('Vault supports stdin, versioned reads, history, soft deletion and restore', async t => {
  const { cli, requests } = await fixture(t);
  const key = 'DB_PASSWORD';
  assert.equal(JSON.parse((await cli(['set', key], secret)).out).version, 2);
  assert.deepEqual(requests.at(-1), { method: 'POST', path: '/c/items', body: { key, value: secret } });
  assert.equal((await cli(['get', key, '--version', '1', '--reason', 'test'])).out, secret);
  assert.deepEqual(requests.at(-1).body, { version: 1, reason: 'test' });
  assert.deepEqual(JSON.parse((await cli(['get', key, '--format', 'json'])).out), { key, value: secret });
  assert.equal(JSON.parse((await cli(['delete', key])).out).deleted, true);
  assert.equal(JSON.parse((await cli(['history', key])).out)[0].version, 2);
  assert.equal(JSON.parse((await cli(['restore', key, '--version', '2'])).out).key, key);
  assert.deepEqual(requests.at(-1).body, { version: 2 });
});

test('run passes literal args, stdin and secrets to a real child, preserving exit status', async t => {
  const { cli } = await fixture(t);
  const script = `
    const data = require('node:fs').readFileSync(0, 'utf8');
    if (process.env.DB_PASSWORD === data && !process.env.SECURSTACK_API_KEY && !process.env.SECURSTACK_VAULT_USER_TOKEN &&
        process.argv[1] === '$HOME; echo nope') process.exit(17);
  `;
  const result = await cli(['run', '--', process.execPath, '-e', script, '--', '$HOME; echo nope'], secret, 'c', true);
  assert.deepEqual(result, { code: 17, out: '', err: '' });
});

test('run fails closed on denied reveals and can select only the requested key', async t => {
  const { cli, requests } = await fixture(t, ['DB_PASSWORD', 'DENIED']);
  const command = ['--', process.execPath, '-e', 'console.log("started")'];
  const failure = await cli(['run', ...command]);
  assert.equal(failure.code, 1);
  assert.match(failure.err, /403/);
  assert.equal(failure.out, '');
  requests.length = 0;
  assert.equal((await cli(['run', '--key', 'DB_PASSWORD', ...command])).out, 'started\n');
  assert.deepEqual(requests.map(r => r.path), ['/c/items/DB_PASSWORD/reveal']);
});

test('invalid inputs and reserved keys are rejected before API access', async t => {
  const { cli, requests } = await fixture(t);
  for (const args of [['restore', 'KEY', '--version', '0'], ['delete', '..'], ['set', 'KEY', 'fixture'],
    ['set', 'KEY'], ['run', '--key', 'NODE_OPTIONS', '--', 'node'], ['run', 'node']]) {
    assert.equal((await cli(args)).code, 1);
  }
  assert.equal(requests.length, 0);
});

test('collection creation uses scoped API key and edit sends only changed fields with user session', async t => {
  const { cli, requests } = await fixture(t);
  const created = await cli(['create', '--name', 'Demo', '--path', 'apps'], '', null);
  assert.deepEqual(JSON.parse(created.out), { id: 'c', name: 'Demo', path: 'apps' });
  assert.deepEqual(requests[0], { method: 'POST', path: '', body: { name: 'Demo', path: 'apps' } });
  const edited = await cli(['edit', '--description', 'Example'], '', 'c', true);
  assert.equal(JSON.parse(edited.out).description, 'Example');
  assert.deepEqual(requests[1], { method: 'PATCH', path: '/c', body: { description: 'Example' } });
});

test('grant changes are scoped to the selected collection and inherited grants are preserved', async t => {
  const { cli, requests } = await fixture(t);
  const admin = args => cli(args, '', 'c', true);
  const result = await admin(['grant', '--subject-type', 'user', '--subject-id', 'u',
    '--permission', 'read', '--key-prefix', 'DB_']);
  assert.equal(JSON.parse(result.out).id, 'g');
  assert.deepEqual(requests[0].body, { subjectType: 'user', subjectId: 'u', permissions: ['read'], keyPrefix: 'DB_' });
  assert.equal(JSON.parse((await admin(['grants'])).out).length, 2);
  for (const id of ['p', 'absent']) assert.equal((await admin(['revoke', '--grant-id', id])).code, 1);
  assert.equal(JSON.parse((await admin(['revoke', '--grant-id', 'g'])).out).deleted, true);
  assert.deepEqual(requests.filter(r => r.method === 'DELETE').map(r => r.path), ['/c/grants/g']);
});

test('admin actions reject missing sessions, ambiguous targets and empty scopes before sending', async t => {
  const { cli, requests } = await fixture(t);
  assert.equal((await cli(['grants'])).code, 1);
  assert.equal((await cli(['edit', '--name', 'Demo'], '', null, true)).code, 1);
  assert.equal((await cli(['grant', '--subject-type', 'role', '--subject-id', 'dev',
    '--permission', 'read', '--key-prefix', ' '], '', 'c', true)).code, 1);
  assert.equal(requests.length, 0);
});
