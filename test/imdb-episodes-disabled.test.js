// IMDB_EPISODE_MATCHING=false: a Cinemeta episode is looked up in each copy by
// its season and episode number only, as before the episode matching existed —
// no copy is left out as cut into parts, and none is renumbered.
process.env.IMDB_EPISODE_MATCHING = 'false';

const { IMDB_EPISODE_MATCHING, findEpisode } = require('./support/internals.js');

function episodes(count, minutes, firstId) {
    return Array.from({ length: count }, (_, i) => ({
        id: String(firstId + i),
        episode_num: i + 1,
        container_extension: 'mkv',
        info: { duration_secs: minutes * 60 }
    }));
}

const SHOW = { seasonCounts: { 1: 31, 2: 12 }, seasonStarts: { 1: 1, 2: 1 }, runtimeMinutes: 150 };

test('the switch reads as off', () => {
    expect(IMDB_EPISODE_MATCHING).toBe(false);
});

test('a copy cut into parts is read as is', () => {
    const info = { episodes: { 1: episodes(45, 45, 100) } };
    expect(findEpisode(info, SHOW, 1, 5)).toEqual({ episode: info.episodes[1][4], why: null });
});

test('a copy that lists the whole show as season 1 is not renumbered', () => {
    const info = { episodes: { 1: episodes(41, 150, 100) } };
    expect(findEpisode(info, SHOW, 2, 1)).toEqual({ episode: null, why: null });
});

test('a copy with the season still finds the episode there', () => {
    const info = { episodes: { '01': [null, { id: '601', episode_num: '2' }], 2: episodes(10, 150, 200) } };
    expect(findEpisode(info, SHOW, 1, 2).episode.id).toBe('601');
    expect(findEpisode(info, SHOW, 2, 3).episode.id).toBe('202');
});
