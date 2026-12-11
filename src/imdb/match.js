// Finding a Cinemeta title in a panel's full movie or series list.
//
// The TMDB id is the main path: most panels tag each item with `tmdb`, and it
// is exact where names are not — one real panel lists Inception as
// "TOD - Inception - 2010", "FR -4KL Inception" and "AR - AR - Inception - 2010_sub".
// The name (plus year) is only a fallback for items that carry no TMDB id.
//
// Both lookups are maps built once per list and kept in WeakMaps keyed by the
// list array itself — the same idea as findStreamById in xtream/data.js. A
// refetched list is a new array, so it gets fresh maps, and an evicted list takes
// its maps with it. Nothing here does I/O.
const { titleOf } = require('../helpers.js');
const { parseYear } = require('../xtream/data.js');

// Movies cost nothing per extra match (one link each). Series cost one
// get_series_info call per match, so fewer are tried.
const MAX_MOVIE_MATCHES = 10;
const MAX_SERIES_MATCHES = 5;

// `tmdb` on most panels, `tmdb_id` on some. "0" and "" mean "none".
function tmdbOf(item) {
    const raw = item?.tmdb ?? item?.tmdb_id;
    const value = raw === undefined || raw === null ? '' : String(raw).trim();
    return value === '0' ? '' : value;
}

// The comparable form of a title: no accents, lower case, punctuation as spaces.
// Used on both sides, so "Spider-Man" and "Spider Man" compare equal.
function normalizeTitle(value) {
    return titleOf(value)
        .normalize('NFD')
        .replace(/[̀-ͯ]/g, '')
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, ' ')
        .trim();
}

// Panels decorate names with language tags, years and quality labels. This
// removes them, but the result is only *added* as a second key next to the plain
// name (see panelTitleKeys): a real title that happens to look like a tag, such
// as "Spider-Man", still matches through its plain form.
function stripPanelDecorations(value) {
    let s = titleOf(value);
    // Leading upper-case tags like "EN - ", "|FR| ", "TOD - ", repeated in
    // "AR - AR - ". Case-sensitive on purpose: real titles are rarely all caps.
    let previous;
    do {
        previous = s;
        s = s.replace(/^\s*(?:\|[A-Z0-9]{2,4}\||[A-Z]{2,4}\s*[-:|])\s*/, '');
    } while (s !== previous);
    return s
        .replace(/\[[^\]]*\]|\([^)]*\)|\|[^|]*\|/g, ' ')          // [4K] (2010) (US) |EN|
        .replace(/_[A-Za-z]+$/, '')                               // _sub, _msub, _fr
        .replace(/\s*-\s*(?:19|20)\d{2}\s*$/, '')                 // " - 2010"
        .replace(/-(?:fr|en|eng|ar|de|es|it|sub|dub)\s*$/i, '')    // "Breaking Bad-fr"
        .replace(/\b(?:4K|UHD|FHD|HD|SD|HEVC|MULTI)\b/g, ' ');
}

function panelTitleKeys(name) {
    const keys = new Set([normalizeTitle(name), normalizeTitle(stripPanelDecorations(name))]);
    keys.delete('');
    return keys;
}

// The item's year, when it states one: a year field, a release date, or a year
// written as "(2010)" or " - 2010" in the name. A bare number in the name is not
// taken: in "Blade Runner 2049" it is part of the title.
function itemYear(item) {
    const fromField = parseYear(item?.year) ?? parseYear(item?.releaseDate) ?? parseYear(item?.release_date);
    if (fromField) return fromField;
    const inName = /(?:\(|-\s*)((?:19|20)\d{2})\)?/.exec(titleOf(item?.name));
    return inName ? Number(inName[1]) : null;
}

// Remakes share names, so two known years must be close. One year of slack
// covers release-date differences between countries.
function yearsAgree(a, b) {
    return !a || !b || Math.abs(a - b) <= 1;
}

const tmdbIndexes = new WeakMap();
const titleIndexes = new WeakMap();

function tmdbIndex(list) {
    let index = tmdbIndexes.get(list);
    if (!index) {
        index = new Map();
        for (const item of list) {
            const tmdb = tmdbOf(item);
            if (!tmdb) continue;
            if (!index.has(tmdb)) index.set(tmdb, []);
            index.get(tmdb).push(item);
        }
        tmdbIndexes.set(list, index);
    }
    return index;
}

// Only items without a TMDB id: an item whose id differs from the wanted one is
// a different title, however similar its name.
function titleIndex(list) {
    let index = titleIndexes.get(list);
    if (!index) {
        index = new Map();
        for (const item of list) {
            if (!item || tmdbOf(item)) continue;
            for (const key of panelTitleKeys(item.name)) {
                if (!index.has(key)) index.set(key, []);
                index.get(key).push(item);
            }
        }
        titleIndexes.set(list, index);
    }
    return index;
}

// The items of `list` that are the wanted title, best first: TMDB matches if any,
// otherwise name-and-year matches. Sorted by id so pages of streams are stable,
// de-duplicated, and capped at `limit`.
function findMatches(list, { name, year, tmdbId }, { idField, limit }) {
    if (!Array.isArray(list)) return [];
    let found = tmdbId ? (tmdbIndex(list).get(String(tmdbId)) || []) : [];
    if (!found.length) {
        const wanted = normalizeTitle(name);
        found = wanted
            ? (titleIndex(list).get(wanted) || []).filter(item => yearsAgree(itemYear(item), year))
            : [];
    }
    const seen = new Set();
    return found
        .filter(item => {
            const id = String(item?.[idField] ?? '');
            if (!/^\d+$/.test(id) || seen.has(id)) return false;
            seen.add(id);
            return true;
        })
        .sort((a, b) => Number(a[idField]) - Number(b[idField]))
        .slice(0, limit);
}

module.exports = {
    MAX_MOVIE_MATCHES,
    MAX_SERIES_MATCHES,
    tmdbOf,
    normalizeTitle,
    stripPanelDecorations,
    panelTitleKeys,
    itemYear,
    yearsAgree,
    tmdbIndex,
    titleIndex,
    findMatches
};
