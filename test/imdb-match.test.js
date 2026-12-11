// The pure half of the Cinemeta feature: reading an IMDb id, cleaning panel
// names, and finding a title in a list by TMDB id or by name and year. The names
// below are shaped like ones seen on a real panel.
process.env.CONFIG_SECRET = 'test-secret-for-unit-tests';

const {
    parseImdbId,
    readCinemetaUrl,
    DEFAULT_CINEMETA_URL,
    tmdbOf,
    normalizeTitle,
    panelTitleKeys,
    itemYear,
    findMatches
} = require('./support/internals.js');

const OPTS = { idField: 'stream_id', limit: 10 };

describe('parseImdbId', () => {
    test('reads a movie id and an episode id', () => {
        expect(parseImdbId('tt1375666')).toEqual({ imdbId: 'tt1375666', season: null, episode: null });
        expect(parseImdbId('tt0903747:1:2')).toEqual({ imdbId: 'tt0903747', season: 1, episode: 2 });
    });

    test('refuses anything else', () => {
        for (const bad of ['tt12x', 'tt1:1', 'tt1:a:2', 'tt', 'xtremio_movie_5', '', null, 'tt1:1:2:3', ' tt1']) {
            expect(parseImdbId(bad), JSON.stringify(bad)).toBeNull();
        }
    });
});

describe('readCinemetaUrl', () => {
    const log = { warn: vi.fn() };
    beforeEach(() => log.warn.mockClear());

    test('defaults when unset or blank', () => {
        expect(readCinemetaUrl(undefined, log)).toBe(DEFAULT_CINEMETA_URL);
        expect(readCinemetaUrl('  ', log)).toBe(DEFAULT_CINEMETA_URL);
        expect(log.warn).not.toHaveBeenCalled();
    });

    test('accepts an http(s) address', () => {
        expect(readCinemetaUrl('https://cinemeta.example/', log)).toBe('https://cinemeta.example');
    });

    test('ignores a bad value or one with credentials, with a warning', () => {
        expect(readCinemetaUrl('ftp://cinemeta.example', log)).toBe(DEFAULT_CINEMETA_URL);
        expect(readCinemetaUrl('https://user:pw@cinemeta.example', log)).toBe(DEFAULT_CINEMETA_URL);
        expect(log.warn).toHaveBeenCalledTimes(2);
        // The refused value is not echoed, so a password in it stays out of the log.
        expect(log.warn.mock.calls.join(' ')).not.toContain('pw@');
    });
});

describe('title cleaning', () => {
    test('tmdbOf reads tmdb or tmdb_id, and treats 0 and blank as none', () => {
        expect(tmdbOf({ tmdb: '27205' })).toBe('27205');
        expect(tmdbOf({ tmdb: 27205 })).toBe('27205');
        expect(tmdbOf({ tmdb_id: '1396' })).toBe('1396');
        expect(tmdbOf({ tmdb: '0' })).toBe('');
        expect(tmdbOf({ tmdb: '' })).toBe('');
        expect(tmdbOf({})).toBe('');
    });

    test('normalizeTitle drops accents, case and punctuation', () => {
        expect(normalizeTitle('Amélie')).toBe('amelie');
        expect(normalizeTitle('Spider-Man: No Way Home')).toBe('spider man no way home');
        // JSON_NUMERIC_CHECK sends an all-digit title as a number.
        expect(normalizeTitle(1917)).toBe('1917');
        expect(normalizeTitle(null)).toBe('');
    });

    test('panel decorations are stripped into an extra key', () => {
        const cases = {
            'SE - Spell - 2020': 'spell',
            'Tantara (2026)_sub': 'tantara',
            'EN - Inception (2010) [4K]': 'inception',
            'AR - AR - Inception - 2010_sub': 'inception',
            '|EN| The Matrix': 'the matrix',
            'Breaking Bad (US)_msub': 'breaking bad',
            'Breaking Bad-fr': 'breaking bad'
        };
        for (const [raw, clean] of Object.entries(cases)) {
            expect([...panelTitleKeys(raw)], raw).toContain(clean);
        }
    });

    test('the plain name is always a key, so a title that looks decorated still matches', () => {
        expect([...panelTitleKeys('Spider-Man')]).toContain('spider man');
        expect([...panelTitleKeys('Blade Runner 2049')]).toContain('blade runner 2049');
    });

    test('itemYear reads fields, or a year written as one in the name', () => {
        expect(itemYear({ year: '2010' })).toBe(2010);
        expect(itemYear({ releaseDate: '2008-01-20' })).toBe(2008);
        expect(itemYear({ release_date: '2008-01-20' })).toBe(2008);
        expect(itemYear({ name: 'Inception (2010)' })).toBe(2010);
        expect(itemYear({ name: 'SE - Spell - 2020' })).toBe(2020);
        // Part of the title, not a year.
        expect(itemYear({ name: 'Blade Runner 2049' })).toBeNull();
    });

    test('itemYear reads the year at the end, never a title that starts with one', () => {
        expect(itemYear({ name: 'FR - 1917 (2019)' })).toBe(2019);
        expect(itemYear({ name: 'EN - 2001: A Space Odyssey' })).toBeNull();
        expect(itemYear({ name: 'EN - 2012' })).toBeNull();
        expect(itemYear({ name: 'Inception (2010) [4K]' })).toBe(2010);
        expect(itemYear({ name: 'Tantara (2026)_sub' })).toBe(2026);
        expect(itemYear({ name: 'AR - AR - Inception - 2010_sub' })).toBe(2010);
    });

    test('a title with a colon or a dash after a short all-caps word keeps its whole name', () => {
        for (const [raw, wrong] of [
            ['TRON: Legacy', 'legacy'],
            ['CSI: Miami', 'miami'],
            ['NCIS: Los Angeles', 'los angeles'],
            ['FBI: International', 'international']
        ]) {
            expect([...panelTitleKeys(raw)], raw).not.toContain(wrong);
        }
    });
});

describe('findMatches', () => {
    const list = [
        { stream_id: 12, name: 'FR - Inception - 2010', tmdb: '27205' },
        { stream_id: 11, name: 'EN - Inception (2010)', tmdb: 27205 },
        { stream_id: 11, name: 'duplicate id', tmdb: '27205' },
        { stream_id: 30, name: 'Inception', tmdb: '999' },
        { stream_id: 40, name: 'EN - Old Movie (1999)' },
        { stream_id: 41, name: 'Old Movie (2015)' },
        { stream_id: 'x', name: 'Old Movie' }
    ];

    test('a TMDB match wins, sorted by id and de-duplicated', () => {
        const found = findMatches(list, { name: 'Inception', year: 2010, tmdbId: '27205' }, OPTS);
        expect(found.map(i => i.stream_id)).toEqual([11, 12]);
    });

    test('an item with a different TMDB id is never matched by its name', () => {
        const found = findMatches(list, { name: 'Inception', year: 2010, tmdbId: '424242' }, OPTS);
        expect(found).toEqual([]);
    });

    test('falls back to name and year for items without a TMDB id', () => {
        const found = findMatches(list, { name: 'Old Movie', year: 1999, tmdbId: '' }, OPTS);
        // 41 is a 2015 remake, and 'x' is not a usable id.
        expect(found.map(i => i.stream_id)).toEqual([40]);
    });

    test('a year one off still matches; an unknown year does not block', () => {
        expect(findMatches(list, { name: 'Old Movie', year: 2000, tmdbId: '' }, OPTS).map(i => i.stream_id)).toEqual([40]);
        expect(findMatches(list, { name: 'Old Movie', year: null, tmdbId: '' }, OPTS).map(i => i.stream_id)).toEqual([40, 41]);
    });

    test('a film whose title is a year is still found by name', () => {
        const films = [{ stream_id: 50, name: 'FR - 1917 (2019)' }];
        expect(findMatches(films, { name: '1917', year: 2019, tmdbId: '' }, OPTS).map(i => i.stream_id)).toEqual([50]);
    });

    test('a different title that ends the same way is not offered', () => {
        const films = [{ stream_id: 60, name: 'TRON: Legacy (2010)' }];
        expect(findMatches(films, { name: 'Legacy', year: 2010, tmdbId: '' }, OPTS)).toEqual([]);
    });

    test('respects the limit', () => {
        const many = Array.from({ length: 20 }, (_, i) => ({ stream_id: 100 - i, name: 'X', tmdb: '7' }));
        const found = findMatches(many, { name: 'X', year: null, tmdbId: '7' }, { idField: 'stream_id', limit: 3 });
        expect(found.map(i => i.stream_id)).toEqual([81, 82, 83]);
    });

    test('nothing to match on, or no list, finds nothing', () => {
        expect(findMatches(list, { name: '', year: null, tmdbId: '' }, OPTS)).toEqual([]);
        expect(findMatches(null, { name: 'Inception', year: 2010, tmdbId: '27205' }, OPTS)).toEqual([]);
    });

    test('a refetched list (a new array) is indexed afresh', () => {
        const first = [{ stream_id: 1, name: 'A', tmdb: '5' }];
        expect(findMatches(first, { tmdbId: '5' }, OPTS)).toHaveLength(1);
        const second = [{ stream_id: 2, name: 'A', tmdb: '6' }];
        expect(findMatches(second, { tmdbId: '5' }, OPTS)).toHaveLength(0);
    });
});
