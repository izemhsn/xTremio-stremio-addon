// A Cinemeta lookup that fails is remembered for CACHE_FAILURE_TTL, so an outage
// or a title Cinemeta does not know costs one request per minute rather than one
// (and, when Cinemeta hangs, an 8-second wait) per movie or episode opened. A good
// answer is still kept for a day.
process.env.CONFIG_SECRET = 'test-secret-for-unit-tests';
process.env.ALLOW_PRIVATE_NETWORKS = 'true';
process.env.CINEMETA_URL = 'http://cinemeta.test';

const { getCinemetaMeta, cinemetaCache, CACHE_FAILURE_TTL } = require('./support/internals.js');

const realFetch = global.fetch;
const DAY = 24 * 60 * 60 * 1000;

let calls;
let status;
let now;

beforeEach(() => {
    cinemetaCache.map.clear();
    calls = 0;
    status = 200;
    now = 1_000_000_000_000;
    vi.spyOn(Date, 'now').mockImplementation(() => now);
    global.fetch = async () => {
        calls++;
        return {
            ok: status === 200,
            status,
            headers: { get: () => null },
            json: async () => ({ meta: { name: 'Inception', year: '2010', moviedb_id: 27205 } })
        };
    };
});

afterEach(() => {
    vi.restoreAllMocks();
    global.fetch = realFetch;
});

for (const failing of [500, 404]) {
    test(`an HTTP ${failing} is remembered: the next lookup fails at once, without asking again`, async () => {
        status = failing;
        await expect(getCinemetaMeta('movie', 'tt1375666')).rejects.toThrow(`HTTP ${failing}`);
        now += CACHE_FAILURE_TTL - 1;
        // The same error as the first time, so the route logs and answers the same.
        await expect(getCinemetaMeta('movie', 'tt1375666')).rejects.toThrow(`HTTP ${failing}`);
        expect(calls).toBe(1);
    });
}

test('a remembered failure is tried again once CACHE_FAILURE_TTL has passed', async () => {
    status = 500;
    await expect(getCinemetaMeta('movie', 'tt1375666')).rejects.toThrow();
    now += CACHE_FAILURE_TTL + 1;
    status = 200;
    await expect(getCinemetaMeta('movie', 'tt1375666')).resolves.toEqual({ name: 'Inception', year: 2010, tmdbId: '27205' });
    expect(calls).toBe(2);
});

test('a failure for one title does not block another', async () => {
    status = 500;
    await expect(getCinemetaMeta('movie', 'tt1375666')).rejects.toThrow();
    status = 200;
    await expect(getCinemetaMeta('movie', 'tt0000002')).resolves.toMatchObject({ name: 'Inception' });
    expect(calls).toBe(2);
});

test('a series answer is kept for six hours, since its season lengths grow while it airs', async () => {
    const SIX_HOURS = 6 * 60 * 60 * 1000;
    await getCinemetaMeta('series', 'tt0903747');
    now += SIX_HOURS - 1;
    await getCinemetaMeta('series', 'tt0903747');
    expect(calls).toBe(1);
    now += 2;
    await getCinemetaMeta('series', 'tt0903747');
    expect(calls).toBe(2);
});

test('a good answer is still kept for a day', async () => {
    await getCinemetaMeta('movie', 'tt1375666');
    now += DAY - 1;
    await getCinemetaMeta('movie', 'tt1375666');
    expect(calls).toBe(1);
    now += 2;
    await getCinemetaMeta('movie', 'tt1375666');
    expect(calls).toBe(2);
});
