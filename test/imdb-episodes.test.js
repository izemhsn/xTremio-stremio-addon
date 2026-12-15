// Episode lookup for Cinemeta episode ids (src/imdb/episodes.js): the season and
// episode Cinemeta asks for, found in one panel copy of the series — directly, by
// its running number when the copy lists everything as season 1, and never in a
// copy whose episodes are cut into parts.
const {
    parseRuntimeMinutes,
    countSeasonEpisodes,
    seasonFirstEpisodes,
    episodeMinutes,
    looksSplit,
    runningEpisodeNumber,
    findEpisode
} = require('./support/internals.js');

// `count` episodes numbered from 1, each `minutes` long, with ids from `firstId`.
function episodes(count, minutes, firstId = 1000) {
    return Array.from({ length: count }, (_, i) => ({
        id: String(firstId + i),
        episode_num: i + 1,
        container_extension: 'mkv',
        info: { duration_secs: minutes * 60 }
    }));
}

// The show from the bug report: 31 episodes in season 1, 12 in season 2,
// episodes of about two and a half hours.
const SHOW = { seasonCounts: { 1: 31, 2: 12 }, runtimeMinutes: 150 };

describe('parseRuntimeMinutes', () => {
    test.each([
        ['133 min', 133],
        ['45min', 45],
        ['2h 13min', 133],
        ['1h', 60],
        [' 90 min ', 90]
    ])('%j is %d minutes', (value, minutes) => {
        expect(parseRuntimeMinutes(value)).toBe(minutes);
    });

    test.each([undefined, null, '', 'N/A', '0 min', 'abc'])('%j is unknown', value => {
        expect(parseRuntimeMinutes(value)).toBeNull();
    });
});

describe('countSeasonEpisodes', () => {
    test('counts distinct episodes per season and leaves out specials (season 0)', () => {
        const videos = [
            { season: 0, episode: 1 },
            { season: 1, episode: 1 },
            { season: 1, episode: 2 },
            { season: 1, episode: 2 },
            { season: 2, episode: 1 },
            { season: 'x', episode: 1 },
            null
        ];
        expect(countSeasonEpisodes(videos)).toEqual({ 1: 2, 2: 1 });
    });

    // Review finding: an off-by-one here makes a renumbered copy play the
    // neighbouring episode.
    test('an episode 0 (a pilot) inside a season is not counted', () => {
        const videos = [0, 1, 2, 3].map(episode => ({ season: 1, episode }));
        expect(countSeasonEpisodes(videos)).toEqual({ 1: 3 });
    });

    test('a gap in Cinemeta\'s list does not shorten the season', () => {
        // Episode 2 missing from Cinemeta: the season still ends at episode 4.
        const videos = [1, 3, 4].map(episode => ({ season: 1, episode }));
        expect(countSeasonEpisodes(videos)).toEqual({ 1: 4 });
    });

    test('a season numbered on from the last (27 to 61) is 35 long, not 61', () => {
        // Ertuğrul on Cinemeta: season 1 is 1..26, season 2 is 27..61.
        const videos = [
            ...Array.from({ length: 26 }, (_, i) => ({ season: 1, episode: i + 1 })),
            ...Array.from({ length: 35 }, (_, i) => ({ season: 2, episode: i + 27 }))
        ];
        expect(countSeasonEpisodes(videos)).toEqual({ 1: 26, 2: 35 });
        expect(seasonFirstEpisodes(videos)).toEqual({ 1: 1, 2: 27 });
    });

    test('anything that is not a list is no counts', () => {
        expect(countSeasonEpisodes(undefined)).toEqual({});
    });
});

describe('episodeMinutes', () => {
    test('reads duration_secs, or the duration clock when that is all there is', () => {
        expect(episodeMinutes({ info: { duration_secs: '5400' } })).toBe(90);
        expect(episodeMinutes({ info: { duration: '01:52:30' } })).toBe(112.5);
    });

    test('is unknown when the panel says nothing usable', () => {
        expect(episodeMinutes({})).toBeNull();
        expect(episodeMinutes({ info: { duration_secs: 0, duration: '52:30' } })).toBeNull();
        expect(episodeMinutes(null)).toBeNull();
    });
});

describe('looksSplit', () => {
    test('45-minute parts of a 150-minute show are split', () => {
        expect(looksSplit(episodes(10, 45), 150)).toBe(true);
    });

    test('episodes close to the show length are not split', () => {
        // Kuruluş Osman on a real panel: 120-minute files, Cinemeta says 133.
        expect(looksSplit(episodes(10, 120), 133)).toBe(false);
    });

    test('the median decides, so one short episode does not condemn a copy', () => {
        const list = episodes(5, 140);
        list[0].info.duration_secs = 20 * 60;
        expect(looksSplit(list, 150)).toBe(false);
    });

    test('without a runtime or any episode length, nothing is called split', () => {
        expect(looksSplit(episodes(10, 45), null)).toBe(false);
        expect(looksSplit([{ id: '1', episode_num: 1 }], 150)).toBe(false);
    });
});

describe('runningEpisodeNumber', () => {
    test('adds up the earlier seasons', () => {
        expect(runningEpisodeNumber({ 1: 31, 2: 12 }, 2, 1)).toBe(32);
        expect(runningEpisodeNumber({ 1: 36, 2: 37, 3: 28 }, 3, 28)).toBe(101);
    });

    test('counts from where Cinemeta starts the season', () => {
        // Season 2 numbered 27..61: its episode 27 is the 27th of the show.
        expect(runningEpisodeNumber({ 1: 26, 2: 35 }, 2, 27, { 1: 1, 2: 27 })).toBe(27);
        expect(runningEpisodeNumber({ 1: 26, 2: 35 }, 2, 61, { 1: 1, 2: 27 })).toBe(61);
        // Below the season's first episode is not an episode of the season.
        expect(runningEpisodeNumber({ 1: 26, 2: 35 }, 2, 3, { 1: 1, 2: 27 })).toBeNull();
    });

    test('is unknown when Cinemeta does not list an earlier season', () => {
        expect(runningEpisodeNumber({ 2: 12 }, 2, 1)).toBeNull();
    });
});

describe('findEpisode', () => {
    test('a copy with the season finds the episode there', () => {
        const info = { episodes: { 1: episodes(31, 150, 100), 2: episodes(10, 150, 200) } };
        expect(findEpisode(info, SHOW, 2, 3).episode.id).toBe('202');
    });

    test('a pilot numbered 0 on Cinemeta does not shift the renumbering', () => {
        // Cinemeta: S1E0 (pilot), S1E1..31, S2E1..12. S2E1 is still episode 32.
        const videos = [
            ...Array.from({ length: 32 }, (_, i) => ({ season: 1, episode: i })),
            ...Array.from({ length: 12 }, (_, i) => ({ season: 2, episode: i + 1 }))
        ];
        const show = { seasonCounts: countSeasonEpisodes(videos), runtimeMinutes: 150 };
        const info = { episodes: { 1: episodes(41, 150, 100) } };
        expect(findEpisode(info, show, 2, 1).episode.episode_num).toBe(32);
    });

    test('a show numbered on across seasons is renumbered from where each season starts', () => {
        const show = { seasonCounts: { 1: 26, 2: 35 }, seasonStarts: { 1: 1, 2: 27 }, runtimeMinutes: 120 };
        const info = { episodes: { 1: episodes(61, 120, 100) } };
        expect(findEpisode(info, show, 2, 27).episode.episode_num).toBe(27);
    });

    test('a copy that lists the whole show as season 1 finds S2E1 as its episode 32', () => {
        const info = { episodes: { 1: episodes(41, 150, 100) } };
        const { episode } = findEpisode(info, SHOW, 2, 1);
        expect(episode.id).toBe('131');
        expect(episode.episode_num).toBe(32);
    });

    test('a copy cut into parts gives nothing, in season 1 too', () => {
        const info = { episodes: { 1: episodes(45, 45, 100) } };
        expect(findEpisode(info, SHOW, 1, 5).episode).toBeNull();
        expect(findEpisode(info, SHOW, 2, 1).episode).toBeNull();
        expect(findEpisode(info, SHOW, 1, 5).why).toMatch(/parts/);
    });

    test('a season with far more episodes than on Cinemeta is cut into parts, even without lengths', () => {
        // Cinemeta gives no runtime for some shows; 180 "episodes" for a season of
        // 36 are parts all the same.
        const list = episodes(180, 30, 100).map(e => ({ ...e, info: {} }));
        const show = { seasonCounts: { 1: 36, 2: 37 }, runtimeMinutes: null };
        const { episode, why } = findEpisode({ episodes: { 1: list } }, show, 1, 5);
        expect(episode).toBeNull();
        expect(why).toMatch(/parts/);
    });

    test('only the season cut into parts is left out, not the copy\'s other seasons', () => {
        const show = { seasonCounts: { 1: 27, 2: 37 }, runtimeMinutes: 133 };
        const info = { episodes: { 1: episodes(90, 120, 100), 2: episodes(37, 130, 300) } };
        expect(findEpisode(info, show, 1, 5).episode).toBeNull();
        expect(findEpisode(info, show, 2, 5).episode.id).toBe('304');
    });

    test('a copy holding the whole show as season 1 keeps its season 1 links', () => {
        // Kuruluş Osman on a real panel: 85 episodes as season 1, of a show whose
        // season 1 has 27 and whole run 194. Its S1E5 is the show's S1E5.
        const show = { seasonCounts: { 1: 27, 2: 37, 3: 34, 4: 32, 5: 34, 6: 30 }, runtimeMinutes: 133 };
        const info = { episodes: { 1: episodes(85, 120, 100) } };
        expect(findEpisode(info, show, 1, 5).episode.id).toBe('104');
        expect(findEpisode(info, show, 2, 1).episode.episode_num).toBe(28);
    });

    test('a one-season copy with far more episodes than the whole show is cut into parts', () => {
        // Kara Sevda on a real panel: 236 "episodes" of a 74-episode show.
        const show = { seasonCounts: { 1: 35, 2: 39 }, runtimeMinutes: 142 };
        const info = { episodes: { 1: episodes(236, 130, 100) } };
        expect(findEpisode(info, show, 1, 5).episode).toBeNull();
    });

    test('every episode listed twice is not "too many": distinct numbers are counted', () => {
        // A real panel lists each Simpsons episode twice (two files): 44 entries,
        // 22 episodes, numbered right.
        const show = { seasonCounts: { 4: 22 }, runtimeMinutes: 23 };
        const once = episodes(22, 23, 100);
        const twice = [...once, ...once.map(e => ({ ...e, id: String(Number(e.id) + 500) }))];
        expect(findEpisode({ episodes: { 4: twice } }, show, 4, 13).episode.id).toBe('112');
    });

    test('a few more episodes than Cinemeta lists is not "cut into parts"', () => {
        const show = { seasonCounts: { 9: 23 }, runtimeMinutes: 22 };
        const info = { episodes: { 9: episodes(27, 22, 100) } };
        expect(findEpisode(info, show, 9, 3).episode.id).toBe('102');
    });

    test('a one-season copy with more episodes than the whole show is not renumbered', () => {
        // No lengths to judge by, but 45 episodes of a 43-episode show cannot be
        // the same episodes.
        const list = episodes(45, 150, 100).map(e => ({ ...e, info: {} }));
        expect(findEpisode({ episodes: { 1: list } }, SHOW, 2, 1).episode).toBeNull();
    });

    test('a copy whose only season is not season 1 is not renumbered', () => {
        const info = { episodes: { 2: episodes(12, 150, 100) } };
        expect(findEpisode(info, SHOW, 3, 1).episode).toBeNull();
    });

    test('a copy with several seasons but not the one asked for is not renumbered', () => {
        const info = { episodes: { 1: episodes(31, 150, 100), 3: episodes(5, 150, 200) } };
        expect(findEpisode(info, SHOW, 2, 1).episode).toBeNull();
    });

    test('a copy that has the season but not the episode is not renumbered', () => {
        const info = { episodes: { 1: episodes(31, 150, 100), 2: episodes(3, 150, 200) } };
        expect(findEpisode(info, SHOW, 2, 5).episode).toBeNull();
    });

    test('no renumbering without Cinemeta season counts', () => {
        const info = { episodes: { 1: episodes(41, 150, 100) } };
        expect(findEpisode(info, { runtimeMinutes: 150 }, 2, 1).episode).toBeNull();
    });

    test('padded season keys, string episode numbers and null entries still work', () => {
        const info = { episodes: { '01': [null, { id: '601', episode_num: '2', container_extension: 'mp4' }] } };
        expect(findEpisode(info, SHOW, 1, 2).episode.id).toBe('601');
    });

    test('an entry without a numeric id is never returned', () => {
        const info = { episodes: { 1: [{ id: 'abc', episode_num: 1 }] } };
        expect(findEpisode(info, SHOW, 1, 1).episode).toBeNull();
    });

    // Review finding: Cinemeta's runtime for some mini-series is the whole run.
    test('a mini-series whose Cinemeta runtime is the whole show is not cut into parts', () => {
        // Five one-hour episodes; Cinemeta says "5h 30min" for the series.
        const show = { seasonCounts: { 1: 5 }, runtimeMinutes: 330 };
        const info = { episodes: { 1: episodes(5, 60, 100) } };
        expect(findEpisode(info, show, 1, 3).episode.id).toBe('102');
    });

    // Review finding: Cinemeta lists only aired episodes, and its answer is cached.
    test('a season still airing, a few episodes ahead of Cinemeta, is not cut into parts', () => {
        const show = { seasonCounts: { 1: 10, 2: 1 }, runtimeMinutes: 45 };
        const info = { episodes: { 1: episodes(10, 45, 100), 2: episodes(4, 45, 200) } };
        expect(findEpisode(info, show, 2, 1).episode.id).toBe('200');
    });

    test('a short season cut in two is still cut into parts', () => {
        const show = { seasonCounts: { 1: 6, 2: 6 }, runtimeMinutes: null };
        const parts = episodes(12, 30, 100).map(e => ({ ...e, info: {} }));
        const info = { episodes: { 1: parts, 2: episodes(6, 60, 200) } };
        expect(findEpisode(info, show, 1, 2).episode).toBeNull();
    });

    // Review finding: PHP panels send seasons 0, 1, 2... as a list, not an object.
    test('episodes sent as a list are read by index, as before', () => {
        const info = { episodes: [[{ id: '900', episode_num: 1 }], episodes(31, 150, 100)] };
        expect(findEpisode(info, SHOW, 1, 2).episode.id).toBe('101');
    });

    // Review finding: a specials season made a whole-show copy look multi-season.
    test('a specials season does not stop a whole-show copy from being read as one', () => {
        const show = { seasonCounts: { 1: 27, 2: 37, 3: 34, 4: 32, 5: 34, 6: 30 }, runtimeMinutes: 133 };
        const specials = [{ id: '900', episode_num: 1 }, { id: '901', episode_num: 2 }];
        for (const info of [
            { episodes: { 0: specials, 1: episodes(85, 120, 100) } },
            { episodes: [specials, episodes(85, 120, 100)] }
        ]) {
            expect(findEpisode(info, show, 1, 5).episode.id).toBe('104');
            expect(findEpisode(info, show, 2, 1).episode.episode_num).toBe(28);
        }
    });

    test('a panel answer without episodes gives nothing', () => {
        expect(findEpisode(null, SHOW, 1, 1).episode).toBeNull();
        expect(findEpisode({ episodes: [] }, SHOW, 1, 1).episode).toBeNull();
    });
});
