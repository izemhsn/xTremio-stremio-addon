// GET /:config/stream/:type/:id.json — for Cinemeta (IMDb) ids only.
//
// Stremio asks every addon that declares `tt` ids for streams when a user opens
// a movie or episode from its own catalog. This route answers with this
// account's copies of that title, found by TMDB id (see src/imdb/match.js).
//
// It is mounted *before* the xTremio stream route and calls next() for any id
// that is not an IMDb id, or when IMDB_STREAMS=false — so every existing
// `xtremio_*` request reaches src/routes/stream.js exactly as before, and with the
// feature off a `tt` request gets that route's old answer (no streams).
//
// Like the xTremio stream route, every URL handed out points at this server's
// /proxy routes, never at the provider: provider URLs carry the account's
// password. A failure anywhere (Cinemeta, the panel) is an empty list, never an
// error page, because Stremio shows other addons' streams beside these.
const express = require('express');

const { decodeConfig } = require('../config/token.js');
const { titleOf, statedContainerExt, normalizeContainerExt, isNotWebReady } = require('../helpers.js');
const { LOG_REQUESTS } = require('../xtream/client.js');
const { getAllVodStreams, getAllSeriesStreams, getSeriesInfo, getVodInfo } = require('../xtream/data.js');
const { IMDB_STREAMS, parseImdbId, getCinemetaMeta } = require('../imdb/cinemeta.js');
const { findMatches, MAX_MOVIE_MATCHES, MAX_SERIES_MATCHES } = require('../imdb/match.js');
const { getBaseUrl } = require('../http/request.js');
const { withCacheHints } = require('../http/extras.js');
const { isProgrammingError, logRouteError } = require('../http/errors.js');

const router = express.Router();

router.get('/:config/stream/:type/:id.json', async (req, res, next) => {
    const { id, type } = req.params;
    // Not ours: the xTremio stream route handles it, untouched.
    if (!IMDB_STREAMS || !String(id).startsWith('tt')) return next();

    // Failed answers must not be cached; see the catalog route.
    res.setHeader('Cache-Control', 'no-store');
    const cfg = decodeConfig(req.params.config);
    if (!cfg) return res.json({ streams: [] });
    if (LOG_REQUESTS) console.log(`[imdb-stream] type=${JSON.stringify(type)} id=${JSON.stringify(id)}`);

    const parsed = parseImdbId(id);
    // A bare id is a movie and an id with season and episode is an episode;
    // Stremio always sends them with those types.
    const expectedType = parsed && (parsed.season === null ? 'movie' : 'series');
    if (!parsed || type !== expectedType) {
        console.warn(`[imdb-stream] bad request: type=${JSON.stringify(type)} id=${JSON.stringify(id)}`);
        return res.status(400).json({ streams: [] });
    }

    const proxyBase = `${getBaseUrl(req)}/${req.params.config}/proxy`;
    try {
        // `return await`, so a rejection lands in this catch.
        if (parsed.season === null) return await sendMovieStreams(res, cfg, parsed, proxyBase);
        return await sendEpisodeStreams(res, cfg, parsed, proxyBase);
    } catch (e) {
        logRouteError('imdb-stream', e);
        res.json({ streams: [] });
    }
});

// One entry in Stremio's `streams` array. `name` is the column Stremio shows the
// source in; `title` names the panel's copy, so "FR - Inception" and
// "EN - Inception" can be told apart.
function playableStream(url, title, ext, bingeGroup) {
    return {
        url,
        name: 'xTremio',
        title,
        behaviorHints: {
            notWebReady: isNotWebReady(url, ext),
            bingeGroup
        }
    };
}

// The movie's container (mkv, mp4, ...), which becomes the link's extension and
// must be right: the provider serves /movie/.../123.mkv, not 123.mp4. The list
// entry is read first because it costs nothing and real panels fill it in; only
// when it is missing is get_vod_info asked (cached, as for the xTremio movie
// route). If that fails too, mp4 is guessed — the same last resort as that route —
// so a link is still offered rather than dropped.
async function movieContainer(cfg, item) {
    const listed = statedContainerExt(item.container_extension);
    if (listed !== null) return listed;
    try {
        const info = await getVodInfo(cfg, String(item.stream_id));
        return normalizeContainerExt(info?.movie_data?.container_extension);
    } catch (e) {
        if (isProgrammingError(e)) throw e;
        console.warn(`[imdb-stream] get_vod_info failed for movie ${item.stream_id} (${e.message}); guessing mp4`);
        return 'mp4';
    }
}

async function sendMovieStreams(res, cfg, { imdbId }, proxyBase) {
    const [wanted, list] = await Promise.all([
        getCinemetaMeta('movie', imdbId),
        getAllVodStreams(cfg)
    ]);
    const matches = findMatches(list, wanted, { idField: 'stream_id', limit: MAX_MOVIE_MATCHES });
    if (LOG_REQUESTS) console.log(`[imdb-stream] ${imdbId}: ${matches.length} movie match(es)`);

    // At most MAX_MOVIE_MATCHES lookups, and only for entries that name no
    // container, so this stays bounded.
    const exts = await Promise.all(matches.map(item => movieContainer(cfg, item)));

    // Not cached: the container usually comes from the list item, and the xTremio
    // movie route does not cache a container it took from the list either.
    return res.json({
        streams: matches.map((item, i) => {
            const ext = exts[i];
            return playableStream(
                `${proxyBase}/movie/${item.stream_id}.${ext}`,
                titleOf(item.name) || '▶ Play',
                ext,
                `xtremio-movie-${ext}`
            );
        })
    });
}

// The episode list of one season. Panels key seasons as strings ("1"), and
// some pad them ("01"), so the keys are compared as numbers.
function seasonEpisodes(info, season) {
    const episodes = info?.episodes;
    if (!episodes || typeof episodes !== 'object') return [];
    const key = Object.keys(episodes).find(k => Number(k) === season);
    return key !== undefined && Array.isArray(episodes[key]) ? episodes[key] : [];
}

async function sendEpisodeStreams(res, cfg, { imdbId, season, episode }, proxyBase) {
    const [wanted, list] = await Promise.all([
        getCinemetaMeta('series', imdbId),
        getAllSeriesStreams(cfg)
    ]);
    const seriesMatches = findMatches(list, wanted, { idField: 'series_id', limit: MAX_SERIES_MATCHES });

    // One series failing (get_series_info is flaky) must not hide the others.
    const infos = await Promise.allSettled(seriesMatches.map(s => getSeriesInfo(cfg, String(s.series_id))));

    const streams = [];
    let allStated = true;
    infos.forEach((result, i) => {
        const series = seriesMatches[i];
        if (result.status === 'rejected') {
            // A partial answer must not be cached as if it were complete.
            allStated = false;
            console.warn(`[imdb-stream] series ${series.series_id} info failed: ${result.reason?.message}`);
            return;
        }
        // A provider's list can hold null entries; the meta route skips them too.
        const found = seasonEpisodes(result.value, season)
            .find(e => e && Number(e.episode_num) === episode && /^\d+$/.test(String(e.id)));
        if (!found) return;
        if (statedContainerExt(found.container_extension) === null) allStated = false;
        const ext = normalizeContainerExt(found.container_extension);
        streams.push(playableStream(
            `${proxyBase}/series/${found.id}.${ext}`,
            titleOf(series.name) || '▶ Play',
            ext,
            // The same group the xTremio series route uses, so autoplay moves on
            // to the next episode of the same copy.
            `xtremio-series-${series.series_id}-${ext}`
        ));
    });
    if (LOG_REQUESTS) {
        console.log(`[imdb-stream] ${imdbId} S${season}E${episode}: ${seriesMatches.length} series match(es), ${streams.length} stream(s)`);
    }

    // Cached like the xTremio episode route: only when something was found and
    // every container was named rather than guessed.
    return res.json({
        streams,
        ...(streams.length && allStated ? withCacheHints(res, 3600) : {})
    });
}

module.exports = { router };
