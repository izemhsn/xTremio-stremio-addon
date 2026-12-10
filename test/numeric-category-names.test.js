// A category whose name is all digits ("2024") is a genre like any other.
//
// Panels that encode with JSON_NUMERIC_CHECK send such a name as a JSON number.
// The manifest offered it as a genre, Stremio sent it back as the string
// "2024", and the catalog compared the two with ===, so the shelf was always
// empty. (src/helpers.js notes the same panel habit for titles.)
process.env.CONFIG_SECRET = 'test-secret-for-unit-tests';
process.env.ALLOW_PRIVATE_NETWORKS = 'true';

const {
    app,
    encodeConfig,
    catCache,
    vodStreamsCache,
    liveStreamsCache
} = require('./support/internals.js');

const realFetch = global.fetch;
const CFG = encodeConfig({ serverUrl: 'http://provider.test:8080', username: 'alice', password: 'secret' });

const CATS = {
    live: [{ category_id: 11, category_name: 2024 }],
    movies: [{ category_id: 7, category_name: 2024 }, { category_id: 8, category_name: 'Action' }],
    series: []
};
const MOVIES = [
    { stream_id: 101, name: 'Released This Year', category_id: 7, added: 100 },
    { stream_id: 102, name: 'Explosions', category_id: 8, added: 100 }
];
const LIVE = [{ stream_id: 401, name: 'Year Channel', category_id: 11 }];

let server;
let base;

beforeAll(async () => {
    global.fetch = async (url) => {
        const params = new URL(url).searchParams;
        const action = params.get('action');
        // A per-category fetch is answered with that category only, as a panel does.
        const categoryId = params.get('category_id');
        const inCategory = (list) => (categoryId ? list.filter(s => String(s.category_id) === categoryId) : list);
        const data = {
            get_live_categories: CATS.live,
            get_vod_categories: CATS.movies,
            get_series_categories: CATS.series,
            get_live_streams: inCategory(LIVE),
            get_vod_streams: inCategory(MOVIES),
            get_series: []
        }[action] || [];
        return { ok: true, status: 200, headers: { get: () => null }, json: async () => data };
    };
    await new Promise(resolve => { server = app.listen(0, '127.0.0.1', resolve); });
    base = `http://127.0.0.1:${server.address().port}`;
});

afterAll(async () => {
    global.fetch = realFetch;
    await new Promise(resolve => server.close(resolve));
});

beforeEach(() => {
    catCache.clear();
    vodStreamsCache.map.clear();
    liveStreamsCache.map.clear();
});

const getJson = async (path) => (await realFetch(`${base}/${CFG}/${path}`)).json();

test('the manifest offers a numeric category name as a string genre', async () => {
    const manifest = await getJson('manifest.json');
    const movies = manifest.catalogs.find(c => c.id === 'xtremio_movies_new');
    const options = movies.extra.find(e => e.name === 'genre').options;
    expect(options).toContain('2024');
    expect(options.every(o => typeof o === 'string'), JSON.stringify(options)).toBe(true);
});

test('a movie shelf for a numeric category name is not empty', async () => {
    const { metas } = await getJson('catalog/XT-Movies/xtremio_movies_new/genre=2024.json');
    expect(metas.map(m => m.name)).toStrictEqual(['Released This Year']);
});

test('a live shelf for a numeric category name is not empty', async () => {
    const { metas } = await getJson(`catalog/${encodeURIComponent('Live TV')}/xtremio_live/genre=2024.json`);
    expect(metas.map(m => m.name)).toStrictEqual(['Year Channel']);
});
