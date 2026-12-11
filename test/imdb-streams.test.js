// GET /:config/stream/:type/tt....json — xTremio streams for Cinemeta movies
// and episodes — against a fake panel and a fake Cinemeta, both answered by a
// stubbed global.fetch. Also checks that the existing xtremio_* stream route is
// still the one answering its own ids.
process.env.CONFIG_SECRET = 'test-secret-for-unit-tests';
process.env.ALLOW_PRIVATE_NETWORKS = 'true';
process.env.CINEMETA_URL = 'http://cinemeta.test';

const {
    app,
    encodeConfig,
    catCache,
    vodStreamsCache,
    seriesStreamsCache,
    seriesInfoCache,
    vodInfoCache,
    cinemetaCache
} = require('./support/internals.js');

const realFetch = global.fetch;

const PASSWORD = 'hunter2-test-pass';
const CFG = encodeConfig({
    serverUrl: 'http://provider.test:8080',
    username: 'alice',
    password: PASSWORD
});

const VOD = [
    { stream_id: 12, name: 'FR - Inception - 2010', tmdb: '27205', container_extension: 'mp4' },
    { stream_id: 11, name: 'EN - Inception (2010)', tmdb: '27205', container_extension: 'mkv' },
    { stream_id: 13, name: 'Interstellar', tmdb: '157336', container_extension: 'mkv' },
    { stream_id: 14, name: 'EN - Old Movie (1999)', container_extension: 'avi' },
    // The list names no container for these two; get_vod_info does for 15 and fails for 16.
    { stream_id: 15, name: 'No Container Listed', tmdb: '555' },
    { stream_id: 16, name: 'No Container Anywhere', tmdb: '556' }
];

const SERIES = [
    { series_id: 21, name: 'Breaking Bad_sub', tmdb: '1396' },
    { series_id: 22, name: 'Breaking Bad-eng', tmdb: '1396' },
    // Three copies of one show (Cinemeta: 31 episodes in season 1, 12 in season 2,
    // about 150 minutes each), numbered three different ways, as on a real panel.
    { series_id: 31, name: 'Sea (2025)', tmdb: '302063' },
    { series_id: 32, name: 'Sea (2025) ESUB', tmdb: '302063' },
    { series_id: 33, name: 'Sea (2025) Dubbed', tmdb: '302063' },
    // Seven copies of one show: the five lowest ids are cut into parts.
    ...[41, 42, 43, 44, 45].map(id => ({ series_id: id, name: `Parts ${id}`, tmdb: '777' })),
    ...[46, 47].map(id => ({ series_id: id, name: `Whole ${id}`, tmdb: '777' })),
    // Seven copies of another, all whole.
    ...[51, 52, 53, 54, 55, 56, 57].map(id => ({ series_id: id, name: `Copy ${id}`, tmdb: '888' }))
];

// `count` episodes numbered from 1, `minutes` long, with ids from `firstId`.
function seaEpisodes(count, minutes, firstId) {
    return Array.from({ length: count }, (_, i) => ({
        id: String(firstId + i),
        episode_num: i + 1,
        container_extension: 'mkv',
        info: { duration_secs: minutes * 60 }
    }));
}

const SERIES_INFO = {
    21: { episodes: { 1: [{ id: '501', episode_num: 1, container_extension: 'mkv' }, { id: '502', episode_num: 2, container_extension: 'mkv' }] } },
    // A padded season key and a string episode number, as some panels send.
    22: { episodes: { '01': [null, { id: '601', episode_num: '2', container_extension: 'mp4' }] } },
    // Seasons as Cinemeta has them.
    31: { episodes: { 1: seaEpisodes(31, 150, 3100), 2: seaEpisodes(10, 150, 3200) } },
    // Everything as season 1: its episode 32 is Cinemeta's S2E1.
    32: { episodes: { 1: seaEpisodes(41, 150, 3300) } },
    // Every episode cut into 45-minute parts: no part matches an episode number.
    33: { episodes: { 1: seaEpisodes(45, 45, 3400) } },
    // A 10-episode season of one-hour episodes, as 30 parts of 20 minutes...
    ...Object.fromEntries([41, 42, 43, 44, 45].map(id => [id, { episodes: { 1: seaEpisodes(30, 20, id * 100) } }])),
    // ...or whole.
    ...Object.fromEntries([46, 47, 51, 52, 53, 54, 55, 56, 57].map(id => [id, { episodes: { 1: seaEpisodes(10, 60, id * 100) } }]))
};

const TEN_EPISODES = Array.from({ length: 10 }, (_, i) => ({ season: 1, episode: i + 1 }));

const SEA_VIDEOS = [
    ...Array.from({ length: 31 }, (_, i) => ({ season: 1, episode: i + 1 })),
    ...Array.from({ length: 12 }, (_, i) => ({ season: 2, episode: i + 1 }))
];

const CINEMETA = {
    'movie/tt1375666': { meta: { name: 'Inception', year: '2010', moviedb_id: 27205 } },
    'movie/tt0000014': { meta: { name: 'Old Movie', year: '1999' } },
    'movie/tt9999999': { meta: { name: 'Nothing Here', year: '2020', moviedb_id: 1 } },
    'movie/tt0000015': { meta: { name: 'No Container Listed', year: '2020', moviedb_id: 555 } },
    'movie/tt0000016': { meta: { name: 'No Container Anywhere', year: '2020', moviedb_id: 556 } },
    'series/tt0903747': { meta: { name: 'Breaking Bad', year: '2008–2013', moviedb_id: 1396 } },
    'series/tt38647499': { meta: { name: 'Sea', year: '2025–', moviedb_id: 302063, runtime: '150 min', videos: SEA_VIDEOS } },
    'series/tt0000777': { meta: { name: 'Seven Copies', year: '2020', moviedb_id: 777, runtime: '60 min', videos: TEN_EPISODES } },
    'series/tt0000888': { meta: { name: 'All Whole', year: '2020', moviedb_id: 888, runtime: '60 min', videos: TEN_EPISODES } }
};

let calls;

function reply(payload, status = 200) {
    return { ok: status >= 200 && status < 300, status, headers: { get: () => null }, json: async () => payload };
}

function stub({ cinemetaStatus = 200 } = {}) {
    calls = [];
    global.fetch = async (input) => {
        const url = new URL(String(input));
        calls.push(url);
        if (url.hostname === 'cinemeta.test') {
            if (cinemetaStatus !== 200) return reply(null, cinemetaStatus);
            const key = url.pathname.replace(/^\/meta\//, '').replace(/\.json$/, '');
            return reply(CINEMETA[key] || {});
        }
        const action = url.searchParams.get('action');
        if (action === 'get_vod_streams') return reply(VOD);
        if (action === 'get_series') return reply(SERIES);
        if (action === 'get_series_info') return reply(SERIES_INFO[url.searchParams.get('series_id')] || {});
        if (action === 'get_vod_info') {
            const vodId = url.searchParams.get('vod_id');
            if (vodId === '16') return reply(null, 500);
            return reply({ info: { name: 'Movie' }, movie_data: { stream_id: Number(vodId), container_extension: 'mkv' } });
        }
        return reply([]);
    };
}

let server;
let base;

beforeAll(async () => {
    await new Promise(resolve => { server = app.listen(0, '127.0.0.1', resolve); });
    base = `http://127.0.0.1:${server.address().port}`;
});

beforeEach(() => {
    for (const cache of [catCache, vodStreamsCache.map, seriesStreamsCache.map, seriesInfoCache, vodInfoCache.map, cinemetaCache.map]) {
        cache.clear();
    }
    stub();
});

afterAll(async () => {
    global.fetch = realFetch;
    await new Promise(resolve => server.close(resolve));
});

// realFetch: the stub stands in for the server's outbound calls only.
async function get(path, token = CFG) {
    const res = await realFetch(`${base}/${token}${path}`);
    const text = await res.text();
    return { status: res.status, text, body: JSON.parse(text), cacheControl: res.headers.get('cache-control') };
}

test('the manifest has one stream entry, covering xtremio_* ids and tt ids', async () => {
    const { body } = await get('/manifest.json');
    // One entry, not two: a client that takes the first `stream` entry it finds
    // would otherwise never see the tt one.
    expect(body.resources).toEqual([
        'catalog',
        'meta',
        {
            name: 'stream',
            types: ['Live TV', 'XT-Movies', 'XT-Series', 'series', 'movie'],
            idPrefixes: ['xtremio_live_', 'xtremio_movie_', 'xtremio_series_', 'xtremio_episode_', 'tt']
        }
    ]);
    // Unchanged, so meta is not claimed for tt ids and xtremio_* ids match as before.
    expect(body.types).toEqual(['Live TV', 'XT-Movies', 'XT-Series', 'series']);
    expect(body.idPrefixes).toEqual(['xtremio_live_', 'xtremio_movie_', 'xtremio_series_', 'xtremio_episode_']);
});

test('an invalid token gets no streams and makes no outbound call', async () => {
    const { status, body } = await get('/stream/movie/tt1375666.json', 'not-a-token');
    expect(status).toBe(200);
    expect(body).toEqual({ streams: [] });
    expect(calls).toHaveLength(0);
});

test('a malformed id or a mismatched type is left to the existing stream route', async () => {
    // Not a Cinemeta request, so the route passes it on, and the existing stream
    // route gives the answer it always gave for these: 200 with no streams, and
    // nothing fetched from Cinemeta or the panel.
    for (const path of [
        '/stream/movie/tt12x.json',
        '/stream/movie/ttabc.json',
        '/stream/movie/tt1:1.json',
        '/stream/series/tt0903747:a:2.json',
        '/stream/series/tt1375666.json',
        '/stream/movie/tt0903747:1:2.json',
        '/stream/XT-Movies/tt1375666.json',
        '/stream/Live%20TV/tt123.json'
    ]) {
        const { status, body } = await get(path);
        expect(status, path).toBe(200);
        expect(body, path).toEqual({ streams: [] });
    }
    expect(calls).toHaveLength(0);
});

test('a movie gets one proxied link per copy on the panel, found by TMDB id', async () => {
    const { status, body, text } = await get('/stream/movie/tt1375666.json');
    expect(status).toBe(200);
    expect(body.streams).toEqual([
        {
            url: `${base}/${CFG}/proxy/movie/11.mkv`,
            name: 'xTremio',
            title: 'EN - Inception (2010)',
            behaviorHints: { notWebReady: true, bingeGroup: 'xtremio-movie-mkv' }
        },
        {
            url: `${base}/${CFG}/proxy/movie/12.mp4`,
            name: 'xTremio',
            title: 'FR - Inception - 2010',
            behaviorHints: { notWebReady: true, bingeGroup: 'xtremio-movie-mp4' }
        }
    ]);
    // Never the provider's address or the account password.
    expect(text).not.toContain('provider.test');
    expect(text).not.toContain(PASSWORD);
});

test('a movie whose list entry names no container takes it from get_vod_info', async () => {
    const { body } = await get('/stream/movie/tt0000015.json');
    expect(body.streams.map(s => s.url)).toEqual([`${base}/${CFG}/proxy/movie/15.mkv`]);
});

test('when get_vod_info fails too, the container is guessed as mp4 rather than dropping the link', async () => {
    const { status, body } = await get('/stream/movie/tt0000016.json');
    expect(status).toBe(200);
    expect(body.streams.map(s => s.url)).toEqual([`${base}/${CFG}/proxy/movie/16.mp4`]);
});

test('a movie without a TMDB id on either side is matched by name and year', async () => {
    const { body } = await get('/stream/movie/tt0000014.json');
    expect(body.streams.map(s => s.url)).toEqual([`${base}/${CFG}/proxy/movie/14.avi`]);
});

test('a movie the panel does not have gets no streams, uncached', async () => {
    const { status, body, cacheControl } = await get('/stream/movie/tt9999999.json');
    expect(status).toBe(200);
    expect(body).toEqual({ streams: [] });
    expect(cacheControl).toBe('no-store');
});

test('Cinemeta failing is no streams, not an error', async () => {
    stub({ cinemetaStatus: 500 });
    const { status, body, cacheControl } = await get('/stream/movie/tt1375666.json');
    expect(status).toBe(200);
    expect(body).toEqual({ streams: [] });
    expect(cacheControl).toBe('no-store');
});

test('an episode gets a link from every copy of the series that has it', async () => {
    const { status, body, text } = await get('/stream/series/tt0903747:1:2.json');
    expect(status).toBe(200);
    expect(body.streams).toEqual([
        {
            url: `${base}/${CFG}/proxy/series/502.mkv`,
            name: 'xTremio',
            title: 'Breaking Bad_sub',
            behaviorHints: { notWebReady: true, bingeGroup: 'xtremio-series-21-mkv' }
        },
        {
            url: `${base}/${CFG}/proxy/series/601.mp4`,
            name: 'xTremio',
            title: 'Breaking Bad-eng',
            behaviorHints: { notWebReady: true, bingeGroup: 'xtremio-series-22-mp4' }
        }
    ]);
    expect(body.cacheMaxAge).toBe(3600);
    expect(text).not.toContain(PASSWORD);
});

test('an episode the panel does not have gets no streams', async () => {
    const { body, cacheControl } = await get('/stream/series/tt0903747:1:9.json');
    expect(body).toEqual({ streams: [] });
    expect(cacheControl).toBe('no-store');
});

test('season 2 is found in a copy that lists the whole show as season 1', async () => {
    const { body } = await get('/stream/series/tt38647499:2:1.json');
    expect(body.streams.map(s => [s.title, s.url])).toEqual([
        ['Sea (2025)', `${base}/${CFG}/proxy/series/3200.mkv`],
        // Episode 32 of the one-season copy: 31 of season 1, then the first of season 2.
        ['Sea (2025) ESUB', `${base}/${CFG}/proxy/series/3331.mkv`]
    ]);
    // Autoplay stays on the same copy.
    expect(body.streams[1].behaviorHints.bingeGroup).toBe('xtremio-series-32-mkv');
});

test('a copy whose episodes are cut into parts gets no links, in season 1 either', async () => {
    const { body } = await get('/stream/series/tt38647499:1:5.json');
    expect(body.streams.map(s => s.title)).toEqual(['Sea (2025)', 'Sea (2025) ESUB']);
    expect(body.streams.map(s => s.url)).toEqual([
        `${base}/${CFG}/proxy/series/3104.mkv`,
        `${base}/${CFG}/proxy/series/3304.mkv`
    ]);
});

test('past the end of a one-season copy there is nothing to renumber', async () => {
    // S2E12 is episode 43; the ESUB copy stops at 41, the 'Sea (2025)' copy at
    // S2E10, and the Dubbed copy is cut into parts.
    const { body } = await get('/stream/series/tt38647499:2:12.json');
    expect(body).toEqual({ streams: [] });
});

// Review finding: copies left out (cut into parts) used up the five places.
test('copies left out do not hide the good copies after them', async () => {
    const { body } = await get('/stream/series/tt0000777:1:3.json');
    expect(body.streams.map(s => [s.title, s.url])).toEqual([
        ['Whole 46', `${base}/${CFG}/proxy/series/4602.mkv`],
        ['Whole 47', `${base}/${CFG}/proxy/series/4702.mkv`]
    ]);
});

test('when the first five copies all have the episode, no more are asked for', async () => {
    const { body } = await get('/stream/series/tt0000888:1:3.json');
    expect(body.streams.map(s => s.title)).toEqual(['Copy 51', 'Copy 52', 'Copy 53', 'Copy 54', 'Copy 55']);
    expect(calls.filter(u => u.searchParams.get('action') === 'get_series_info')).toHaveLength(5);
});

test('xtremio_* ids are still answered by the existing stream route', async () => {
    const { status, body } = await get('/stream/XT-Movies/xtremio_movie_11.json');
    expect(status).toBe(200);
    // The existing route's shape: '▶ Play', no `name`, container from get_vod_info.
    expect(body.streams).toEqual([{
        url: `${base}/${CFG}/proxy/movie/11.mkv`,
        title: '▶ Play',
        behaviorHints: { notWebReady: true, bingeGroup: 'xtremio-movie-mkv' }
    }]);
    expect(calls.some(u => u.hostname === 'cinemeta.test')).toBe(false);
});
