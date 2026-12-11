// A remembered series failure must last as long as SERIES_INFO_NEGATIVE_TTL_MS
// says, even when that is longer than the series-info map's own age limit
// (CACHE_TTL, 30 minutes): the periodic sweep must not reclaim it early.
//
// Its own file because the setting is read when the module loads.
process.env.CONFIG_SECRET = 'test-secret-for-unit-tests';
process.env.ALLOW_PRIVATE_NETWORKS = 'true';
process.env.SERIES_INFO_NEGATIVE_TTL_MS = String(2 * 60 * 60 * 1000);

const {
    getSeriesInfo,
    readSeriesInfoEntry,
    seriesInfoCache,
    sweepCaches,
    CACHE_TTL,
    SERIES_INFO_NEGATIVE_TTL
} = require('./support/internals.js');

const realFetch = global.fetch;
let calls = 0;
const cfg = { serverUrl: 'http://127.0.0.1:9', username: 'u', password: 'p' };

afterAll(() => { global.fetch = realFetch; });

test('a failure remembered for longer than the map age survives the sweep, and is still served', async () => {
    expect(SERIES_INFO_NEGATIVE_TTL, 'the setting is longer than the map age').toBeGreaterThan(CACHE_TTL);

    // A well-formed but useless answer: remembered as a failure.
    global.fetch = async () => { calls++; return { ok: true, status: 200, json: async () => ({}) }; };
    await getSeriesInfo(cfg, '77');
    expect(readSeriesInfoEntry(cfg, '77')?.negative).toBe(true);

    // 45 minutes on: past the map's 30-minute age, inside the 2-hour setting.
    for (const entry of seriesInfoCache.values()) entry.ts -= 45 * 60 * 1000;
    sweepCaches(Date.now());

    expect(readSeriesInfoEntry(cfg, '77'), 'still remembered after the sweep').toBeTruthy();
    calls = 0;
    await getSeriesInfo(cfg, '77');
    expect(calls, 'served from the remembered failure, not asked again').toBe(0);
});
