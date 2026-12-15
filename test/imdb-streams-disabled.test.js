// IMDB_STREAMS=false is the off switch for the Cinemeta stream feature: the
// manifest and the stream route must then behave exactly as they did before it.
process.env.CONFIG_SECRET = 'test-secret-for-unit-tests';
process.env.ALLOW_PRIVATE_NETWORKS = 'true';
process.env.IMDB_STREAMS = 'false';
process.env.CINEMETA_URL = 'http://cinemeta.test';

const { app, encodeConfig, IMDB_STREAMS } = require('./support/internals.js');

const realFetch = global.fetch;
const CFG = encodeConfig({ serverUrl: 'http://provider.test:8080', username: 'alice', password: 'secret' });

let calls;
let server;
let base;

beforeAll(async () => {
    calls = [];
    global.fetch = async (input) => {
        calls.push(new URL(String(input)));
        return { ok: true, status: 200, headers: { get: () => null }, json: async () => [] };
    };
    await new Promise(resolve => { server = app.listen(0, '127.0.0.1', resolve); });
    base = `http://127.0.0.1:${server.address().port}`;
});

afterAll(async () => {
    global.fetch = realFetch;
    await new Promise(resolve => server.close(resolve));
});

test('the switch is read', () => {
    expect(IMDB_STREAMS).toBe(false);
});

test('the manifest is the one from before the feature', async () => {
    const body = await (await realFetch(`${base}/${CFG}/manifest.json`)).json();
    expect(body.resources).toEqual(['catalog', 'meta', 'stream']);
    expect(body.idPrefixes).not.toContain('tt');
});

test('a tt stream request gets the old answer and never reaches Cinemeta', async () => {
    const res = await realFetch(`${base}/${CFG}/stream/movie/tt1375666.json`);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ streams: [] });
    expect(calls.some(u => u.hostname === 'cinemeta.test')).toBe(false);
});
