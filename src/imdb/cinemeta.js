// Cinemeta lookups: an IMDb id in, the title's name, year and TMDB id out.
//
// Stremio's own catalog (Cinemeta) names movies and episodes by IMDb id
// ("tt1375666", "tt0903747:1:2"). Xtream panels know nothing about IMDb, but most
// of them tag each movie and series with its TMDB id — and Cinemeta returns that
// id (`moviedb_id`) for every title. This module is the bridge: it asks Cinemeta
// once per title and caches the small answer.
//
// The call is to a public service and carries no account data, but it still goes
// through safeFetch so the SSRF guard and DNS pinning apply to every outbound
// request, as they must.
//
// IMDB_STREAMS is the feature's off switch. With it set to false, the manifest
// and every route behave exactly as they did before this feature existed.
const { parseHttpUrl } = require('../helpers.js');
const { safeFetch, discardBody } = require('../net/safe-fetch.js');
const { readJsonCapped } = require('../net/read-capped.js');
const { createKeyedCache, CACHE_BUDGET } = require('../cache/layers.js');
const { parseYear } = require('../xtream/data.js');

const IMDB_STREAMS = process.env.IMDB_STREAMS !== 'false';

const DEFAULT_CINEMETA_URL = 'https://v3-cinemeta.strem.io';

// Read once at load, like every other setting. A value that is not a plain
// http(s) address, or that carries a username or password, is ignored with a
// warning rather than breaking every lookup.
function readCinemetaUrl(raw, log = console) {
    if (raw === undefined || String(raw).trim() === '') return DEFAULT_CINEMETA_URL;
    const parsed = parseHttpUrl(raw);
    if (!parsed || parsed.hasCredentials) {
        log.warn(`[config] CINEMETA_URL is not a usable http(s) address; using ${DEFAULT_CINEMETA_URL}`);
        return DEFAULT_CINEMETA_URL;
    }
    return parsed.url;
}

const CINEMETA_URL = readCinemetaUrl(process.env.CINEMETA_URL);

// A meta answer for a long series lists every episode, so it can reach a few
// hundred KB. Anything far past that is not a Cinemeta answer.
const CINEMETA_MAX_BYTES = 4 * 1024 * 1024;
const CINEMETA_TIMEOUT_MS = 8000;

// Titles do not change names or TMDB ids, so a day is safe; the entries are a
// few dozen bytes each, so many fit.
const CINEMETA_CACHE_TTL_MS = 24 * 60 * 60 * 1000;
const cinemetaCache = createKeyedCache({
    maxEntries: 5000,
    ttl: CINEMETA_CACHE_TTL_MS,
    ledger: CACHE_BUDGET
});

// "tt1375666" is a movie, "tt0903747:1:2" an episode (season 1, episode 2).
// Anything else is not an id this feature handles.
function parseImdbId(id) {
    const match = /^(tt\d+)(?::(\d+):(\d+))?$/.exec(String(id || ''));
    if (!match) return null;
    if (match[2] === undefined) return { imdbId: match[1], season: null, episode: null };
    return { imdbId: match[1], season: Number(match[2]), episode: Number(match[3]) };
}

// The one fetch. Errors are thrown so the cache never keeps a failure: the
// next request simply asks again.
async function fetchCinemetaMeta(type, imdbId) {
    const url = `${CINEMETA_URL}/meta/${type}/${imdbId}.json`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), CINEMETA_TIMEOUT_MS);
    try {
        const res = await safeFetch(url, { signal: controller.signal });
        if (!res.ok) {
            // The body is never read, so release the connection now.
            discardBody(res);
            throw new Error(`cinemeta ${type}/${imdbId} failed: HTTP ${res.status}`);
        }
        const data = await readJsonCapped(res, `cinemeta ${type}/${imdbId}`, CINEMETA_MAX_BYTES);
        const meta = data && typeof data === 'object' ? data.meta : null;
        const name = typeof meta?.name === 'string' ? meta.name : '';
        const tmdbId = meta?.moviedb_id !== undefined && meta?.moviedb_id !== null
            ? String(meta.moviedb_id)
            : '';
        if (!name && !tmdbId) throw new Error(`cinemeta has no usable data for ${type}/${imdbId}`);
        // Only what matching needs is kept, so a cached series is not its whole
        // episode list.
        return {
            name,
            year: parseYear(meta.year ?? meta.releaseInfo) ?? null,
            tmdbId
        };
    } catch (e) {
        if (controller.signal.aborted) {
            throw new Error(`cinemeta ${type}/${imdbId} timed out after ${CINEMETA_TIMEOUT_MS} ms`, { cause: e });
        }
        throw e;
    } finally {
        clearTimeout(timer);
    }
}

// `type` is Stremio's: 'movie' or 'series'.
function getCinemetaMeta(type, imdbId) {
    return cinemetaCache.load(`${type}\n${imdbId}`, () => fetchCinemetaMeta(type, imdbId));
}

module.exports = {
    IMDB_STREAMS,
    CINEMETA_URL,
    DEFAULT_CINEMETA_URL,
    readCinemetaUrl,
    cinemetaCache,
    parseImdbId,
    getCinemetaMeta
};
