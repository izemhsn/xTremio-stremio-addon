// Finding the episode Cinemeta asks for ("season 2, episode 1") in one panel copy
// of a series. Pure functions, no I/O.
//
// Panels do not all number a show the way Cinemeta does. Two cases seen on real
// panels are handled here:
//
// - A copy that lists the whole show as season 1 and keeps counting (31 episodes
//   of season 1, then 32, 33... for season 2). For such a copy, Cinemeta's S2E1 is
//   its episode 32: the episode's running number, from Cinemeta's own season
//   lengths. This is only tried when the copy has no season of that number at all
//   and season 1 is its only season, so a copy that already numbers seasons is
//   read exactly as before.
// - A copy whose episodes are cut into parts (a 2½-hour episode as three files of
//   45 minutes, common in dubbed versions). Its "episode 5" is a part, not the
//   fifth episode, so no number in it can be trusted: such a season gives no
//   links. It is recognised by its episodes being far shorter than Cinemeta's
//   runtime, or by the season holding far more episodes than Cinemeta's (some
//   panels copy the show's runtime onto every part, and Cinemeta has no runtime
//   for some shows, so the length alone misses some).
//
// When the data to judge by is missing (no runtime, no episode lengths, no
// season lengths), nothing is guessed: the copy is read as numbered like Cinemeta,
// as before, and is never renumbered.
//
// IMDB_EPISODE_MATCHING=false turns both off: every copy is read by season and
// episode number only, as before this module existed.
const IMDB_EPISODE_MATCHING = process.env.IMDB_EPISODE_MATCHING !== 'false';

// Episodes shorter than this share of the show's runtime are parts. A split in
// two is about 0.5; a copy of whole episodes is near 1 (120-minute files of a
// show Cinemeta lists at 133 minutes are 0.9).
const SPLIT_RUNTIME_RATIO = 0.6;

// A season with more than this many times Cinemeta's episode count is parts.
// Cut in two is 2; a panel a few episodes off Cinemeta (an extra, a recap) stays
// well under. Distinct episode numbers are counted, since some panels list each
// episode twice (two files of the same episode, numbered right).
const SPLIT_COUNT_RATIO = 1.5;

// ...and at least this many more, so a season still airing (the panel a few
// episodes ahead of Cinemeta) is not taken for parts. A 6-episode season cut in
// two (12) is still caught.
const SPLIT_MIN_EXTRA_EPISODES = 5;

// Cinemeta's `runtime` for a series is the length of one episode: "133 min",
// sometimes "2h 13min". Anything else is unknown (null).
function parseRuntimeMinutes(value) {
    const text = String(value ?? '').trim().toLowerCase();
    const match = /^(?:(\d+)\s*h)?\s*(?:(\d+)\s*min)?$/.exec(text);
    if (!match || (match[1] === undefined && match[2] === undefined)) return null;
    const minutes = Number(match[1] || 0) * 60 + Number(match[2] || 0);
    return minutes > 0 ? minutes : null;
}

// The first and last episode number of each season on Cinemeta, from its
// `videos` list: { 1: { first: 1, last: 31 }, 2: { first: 1, last: 12 } }.
// Season 0 is specials, which panels do not count in their running numbers, so
// it is left out; so is an episode 0 (a pilot), which is not one of the
// numbered episodes.
function seasonRanges(videos) {
    const ranges = {};
    for (const video of Array.isArray(videos) ? videos : []) {
        const season = Number(video?.season);
        const episode = Number(video?.episode);
        if (!Number.isInteger(season) || season < 1 || !Number.isInteger(episode) || episode < 1) continue;
        const range = ranges[season] || (ranges[season] = { first: episode, last: episode });
        range.first = Math.min(range.first, episode);
        range.last = Math.max(range.last, episode);
    }
    return ranges;
}

// How many episodes each season has on Cinemeta: { 1: 31, 2: 12 }.
//
// A season's length is the span of its episode numbers, not how many entries
// it has: an episode missing from Cinemeta's list is still part of the season,
// and some shows are numbered on across seasons (Ertuğrul's season 2 is
// episodes 27 to 61: 35 long). Either way, a wrong length would shift every
// running number after it, and a renumbered copy would play another episode.
function countSeasonEpisodes(videos) {
    const counts = {};
    for (const [season, { first, last }] of Object.entries(seasonRanges(videos))) {
        counts[season] = last - first + 1;
    }
    return counts;
}

// The first episode number of each season on Cinemeta: { 1: 1, 2: 27 } for a
// show numbered on across seasons, 1 for most.
function seasonFirstEpisodes(videos) {
    const starts = {};
    for (const [season, { first }] of Object.entries(seasonRanges(videos))) starts[season] = first;
    return starts;
}

// One panel episode's length in minutes, or null. `duration_secs` is the exact
// one; `duration` is a clock ("01:52:30"). A two-part clock ("52:30") is
// ambiguous and ignored, as in the meta route.
function episodeMinutes(episode) {
    const info = episode?.info;
    const seconds = Number(info?.duration_secs);
    if (seconds > 0) return seconds / 60;
    const clock = /^(\d+):(\d{1,2}):(\d{1,2})$/.exec(String(info?.duration ?? '').trim());
    if (!clock) return null;
    const minutes = Number(clock[1]) * 60 + Number(clock[2]) + Number(clock[3]) / 60;
    return minutes > 0 ? minutes : null;
}

// Whether these episodes are parts of the show's episodes rather than whole
// ones. The median length is used, so one short episode (a recap, a trailer)
// does not condemn a whole copy.
//
// For some mini-series Cinemeta's runtime is the whole run ("5h 30min" for five
// one-hour episodes), not one episode. A runtime that half the show's episodes
// at this copy's length already add up to is such a total, and is not used.
// `showEpisodeCount` is Cinemeta's episode count for the whole show; without it
// the runtime is taken as one episode's.
function looksSplit(episodes, runtimeMinutes, showEpisodeCount) {
    if (!runtimeMinutes) return false;
    const lengths = episodes
        .map(episodeMinutes)
        .filter(minutes => minutes !== null)
        .sort((a, b) => a - b);
    if (lengths.length === 0) return false;
    const median = lengths[Math.floor(lengths.length / 2)];
    if (showEpisodeCount && runtimeMinutes >= median * showEpisodeCount / 2) return false;
    return median < runtimeMinutes * SPLIT_RUNTIME_RATIO;
}

// How many different episode numbers a list holds: an episode listed twice
// counts once.
function distinctEpisodeCount(episodes) {
    const numbers = new Set();
    for (const e of episodes) {
        const number = Number(e?.episode_num);
        if (Number.isInteger(number)) numbers.add(number);
    }
    return numbers.size;
}

// Whether a season holds far more episodes than Cinemeta's same season: parts.
// Unknown (no Cinemeta count) is not parts. Cinemeta lists only aired episodes
// and its answer is cached, so a season still airing can be a few episodes
// ahead on the panel (2 against 1 is double): a handful of extra episodes is
// never enough on its own.
function hasTooManyEpisodes(episodes, cinemetaCount) {
    if (!cinemetaCount) return false;
    const count = distinctEpisodeCount(episodes);
    return count > cinemetaCount * SPLIT_COUNT_RATIO && count - cinemetaCount >= SPLIT_MIN_EXTRA_EPISODES;
}

// Cinemeta's S<season>E<episode> counted from the first episode of season 1:
// S2E1 of a show with 31 episodes in season 1 is 32. `seasonStarts` is where
// Cinemeta starts each season's numbering (1 unless the show is numbered on
// across seasons, see seasonFirstEpisodes). Null when Cinemeta does not list one
// of the earlier seasons, since the count would then be wrong, or when the
// episode is below its season's first.
function runningEpisodeNumber(seasonCounts, season, episode, seasonStarts) {
    const first = seasonStarts?.[season] ?? 1;
    if (episode < first) return null;
    let number = episode - first + 1;
    for (let earlier = 1; earlier < season; earlier++) {
        const count = seasonCounts?.[earlier];
        if (!count) return null;
        number += count;
    }
    return number;
}

// The copy's seasons as [{ season, episodes }], from get_series_info's
// `episodes`. Panels key seasons as strings ("1"), some pad them ("01"), so the
// season is read as a number. PHP panels send seasons 0, 1, 2... as a list
// rather than an object; its index is then the season, read the same way.
function copySeasons(info) {
    const episodes = info?.episodes;
    if (!episodes || typeof episodes !== 'object') return [];
    return Object.keys(episodes)
        .filter(key => Array.isArray(episodes[key]))
        .map(key => ({ season: Number(key), episodes: episodes[key] }));
}

// The entry for episode `number` in one season's list. A provider's list can
// hold null entries, and an entry without a numeric id cannot become a link.
function episodeNumbered(episodes, number) {
    return episodes.find(e => e && Number(e.episode_num) === number && /^\d+$/.test(String(e.id))) || null;
}

// Cinemeta's S<season>E<episode> in one copy of the series.
// `show` is what Cinemeta says about the series:
// { seasonCounts, seasonStarts, runtimeMinutes }.
// Returns { episode, why }: the panel's episode entry or null, and, when a copy
// was passed over for a reason worth logging, that reason.
function findEpisode(info, show, season, episode) {
    const seasons = copySeasons(info);
    const own = seasons.find(s => s.season === season);
    // Switched off: the season's episode by its number, nothing else.
    if (!IMDB_EPISODE_MATCHING) return { episode: own ? episodeNumbered(own.episodes, episode) : null, why: null };
    const total = Object.values(show?.seasonCounts || {}).reduce((sum, count) => sum + count, 0);
    // A copy with season 1 only may hold the whole show in it ("Kuruluş Osman":
    // 85 episodes as season 1), so it is measured against the whole show.
    // A specials season (0) beside it does not make it a multi-season copy.
    const regular = seasons.filter(s => Number.isInteger(s.season) && s.season >= 1);
    const onlySeasonOne = regular.length === 1 && regular[0].season === 1;

    // The copy has this season: read it as is, as before, unless it is parts.
    if (own) {
        const expected = onlySeasonOne ? total : show?.seasonCounts?.[season];
        if (looksSplit(own.episodes, show?.runtimeMinutes, total) || hasTooManyEpisodes(own.episodes, expected)) {
            return { episode: null, why: `season ${season} is cut into parts` };
        }
        return { episode: episodeNumbered(own.episodes, episode), why: null };
    }

    // No such season. Renumber only a copy whose one season is season 1.
    if (season <= 1 || !onlySeasonOne) return { episode: null, why: null };
    const all = regular[0].episodes;
    if (looksSplit(all, show?.runtimeMinutes, total)) {
        return { episode: null, why: 'its episodes are cut into parts' };
    }
    // More episodes than the whole show has: they are not the show's episodes
    // (parts, or extras), so their numbers cannot be trusted.
    if (!total || distinctEpisodeCount(all) > total) return { episode: null, why: null };
    const number = runningEpisodeNumber(show.seasonCounts, season, episode, show.seasonStarts);
    if (number === null) return { episode: null, why: null };
    return { episode: episodeNumbered(all, number), why: null };
}

module.exports = {
    IMDB_EPISODE_MATCHING,
    SPLIT_RUNTIME_RATIO,
    SPLIT_COUNT_RATIO,
    SPLIT_MIN_EXTRA_EPISODES,
    parseRuntimeMinutes,
    countSeasonEpisodes,
    seasonFirstEpisodes,
    episodeMinutes,
    looksSplit,
    distinctEpisodeCount,
    hasTooManyEpisodes,
    runningEpisodeNumber,
    findEpisode
};
