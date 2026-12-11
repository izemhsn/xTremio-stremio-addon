// Audit L-3: `[...items].sort(comparator)` ran on every catalog request, copying
// and sorting up to 50,000 records to keep the 100 the page asked for. Measured
// on a 50k list: 1.7 ms for `new`, 10.7 ms for `popular`, 16.5 ms for `featured`
// — and Stremio fires several catalog requests in parallel on install, so a
// shelf load was 50-100 ms of blocking work on the thread that also relays
// video.
//
// The sorted view is now memoised. What this file pins is not the speed but the
// *invalidation*: a memo over data that can be refetched underneath it is only
// as good as the moment it stops being used, and the rule here is identity — the
// entry is reused only while the array it was derived from is still the array
// the list cache hands back.
//
// Audit M-5 and L-11 then corrected the memo's lifetime and its key. Views live
// in a WeakMap keyed by the list they were sorted from, so they cannot keep an
// evicted list alive, and under one list they are keyed by what
// selectCatalogSource selected rather than by the genre string a client sent.
process.env.CONFIG_SECRET = 'test-secret-for-unit-tests';
process.env.ALLOW_PRIVATE_NETWORKS = 'true';

const v8 = require('node:v8');
const vm = require('node:vm');

const {
    app,
    encodeConfig,
    accountCacheKey,
    CATALOG_KINDS,
    parseCatalogId,
    catalogComparator,
    sortedCatalogItems,
    cachedCatalogSelection,
    rememberCatalogSelection,
    catalogViewKey,
    sortedCatalogViews,
    catCache,
    categoryStreamsCache,
    vodStreamsCache,
    seriesStreamsCache,
    liveStreamsCache,
    FEATURED_PERIOD_MS
} = require('./support/internals.js');

// A view's lifetime is the whole of M-5, and only a collection can show it. The
// flag is set at runtime so `npm test` needs no node options; a context created
// after it is set gets the `gc` global.
v8.setFlagsFromString('--expose-gc');
const gc = vm.runInNewContext('gc');

const realFetch = global.fetch;
const DAY_MS = 86400000;
// One featured order, and so one generation of memoised views. Read from the
// module: the period was a day and is now a week, and these tests are about
// crossing the boundary rather than about how long it is.
const PERIOD_MS = FEATURED_PERIOD_MS;

const CFG_ARGS = { serverUrl: 'http://provider.test:8080', username: 'alice', password: 'secret' };
const CFG = encodeConfig(CFG_ARGS);

const MOVIE_KIND = CATALOG_KINDS.movies;

// Distinct `added` values, so `new` is decided by the field rather than by the
// id tiebreaker — otherwise a memo hit and a fresh sort would be
// indistinguishable from a sort that simply preserved input order.
function movies(n) {
    return Array.from({ length: n }, (_, i) => ({
        stream_id: 100 + i,
        name: `Movie ${String(i).padStart(3, '0')}`,
        category_id: 20,
        added: 1000 + i,
        rating: (i % 5) + 1
    }));
}

function sortedOf(route, items, opts = {}) {
    const { source = items, selection = 'all', now } = opts;
    return sortedCatalogItems(MOVIE_KIND, route, { items, source, selection }, now);
}

// The keys of the views held for one source list, in insertion order.
function viewKeys(source) {
    const entry = sortedCatalogViews.get(source);
    return entry ? [...entry.views.keys()] : [];
}

// True once `ref`'s target has been collected. A WeakRef holds its target until
// the end of the job that created or dereferenced it, so each collection has to
// run on a later turn.
async function collected(ref) {
    for (let i = 0; i < 10; i++) {
        await new Promise(resolve => setImmediate(resolve));
        gc();
        if (ref.deref() === undefined) return true;
    }
    return false;
}

// --- memoisation ----------------------------------------------------------

test('the same shelf, asked twice, is sorted once', () => {
    const route = parseCatalogId('xtremio_movies_new');
    const items = movies(50);

    const first = sortedOf(route, items);
    const second = sortedOf(route, items);

    // Identity, not deepEqual: a second sort would produce an equal array, so
    // only reference equality distinguishes a memo hit from a repeat of the work.
    expect(second, 'the second request re-sorted the list').toBe(first);
    expect(viewKeys(items)).toStrictEqual(['new\nall']);
});

test('the memoised order is the order the sort produces', () => {
    const route = parseCatalogId('xtremio_movies_popular');
    const items = movies(40);
    const expected = [...items].sort(catalogComparator(MOVIE_KIND, 'popular'));

    expect(sortedOf(route, items).map(s => s.stream_id)).toStrictEqual(expected.map(s => s.stream_id));
    // And again, from the cache this time.
    expect(sortedOf(route, items).map(s => s.stream_id)).toStrictEqual(expected.map(s => s.stream_id));
});

test('the cached sort gives exactly the order catalogComparator defines, for every variant', () => {
    // The sort works out each item's keys once rather than per comparison.
    // Messy data on purpose: ties, missing and non-numeric fields, numeric
    // strings, so the id tie-break and the `|| 0` fallbacks all take part.
    const messy = Array.from({ length: 2000 }, (_, i) => ({
        stream_id: i % 7 === 0 ? String(5000 - i) : 5000 - i,
        series_id: 9000 - i,
        name: `Item ${i}`,
        added: i % 3 === 0 ? undefined : String(1700000000 + (i * 37) % 50),
        last_modified: (i * 13) % 40,
        rating: i % 4 === 0 ? 'N/A' : ((i * 7) % 11) / 2
    }));
    const now = Date.UTC(2026, 0, 15);
    for (const kind of [CATALOG_KINDS.movies, CATALOG_KINDS.series]) {
        for (const variant of ['new', 'popular', 'featured']) {
            for (const when of [now, now + PERIOD_MS]) {
                const route = parseCatalogId(`${kind === CATALOG_KINDS.movies ? 'xtremio_movies' : 'xtremio_series'}_${variant}`);
                const items = messy.map(m => ({ ...m }));
                const got = sortedCatalogItems(kind, route, { items, source: items, selection: 'all' }, when);
                const expected = [...items].sort(catalogComparator(kind, variant, when));
                expect(got.map(m => m.name), `${kind.idField} ${variant}`).toStrictEqual(expected.map(m => m.name));
            }
        }
    }
});

test('the source list is never mutated', () => {
    const route = parseCatalogId('xtremio_movies_new');
    const items = movies(20);
    const before = items.map(s => s.stream_id);
    sortedOf(route, items);
    expect(items.map(s => s.stream_id), 'sorted in place').toStrictEqual(before);
});

// --- invalidation ---------------------------------------------------------

test('a refetched list invalidates the sorted view in the same instant', () => {
    const route = parseCatalogId('xtremio_movies_new');
    const items = movies(10);
    const first = sortedOf(route, items);

    // What a TTL refetch produces: an equal list in a new array. The old view is
    // still an accurate sort of *an* old list, which is exactly the trap — only
    // identity catches it.
    const refetched = movies(10).concat({
        stream_id: 999, name: 'Brand New', category_id: 20, added: 9999, rating: 5
    });
    const second = sortedOf(route, refetched);

    expect(second).not.toBe(first);
    expect(second[0].stream_id, 'the newest item from the refetched list should lead').toBe(999);
    expect(viewKeys(refetched)).toStrictEqual(['new\nall']);
});

test('an equal-but-different array is not treated as the same source', () => {
    // This is also what separates two accounts: every list cache is keyed by
    // account, so two accounts' lists are two arrays even when their contents
    // agree.
    const route = parseCatalogId('xtremio_movies_new');
    const items = movies(10);
    const clone = movies(10);

    const first = sortedOf(route, items);
    const second = sortedOf(route, clone);
    expect(second, 'reused a view derived from a different array').not.toBe(first);
    expect(second.map(s => s.stream_id)).toStrictEqual(first.map(s => s.stream_id));
});

// --- key separation -------------------------------------------------------

test('variant and selection separate views over one source; search does not', () => {
    const items = movies(30);
    const now = Date.UTC(2026, 0, 1, 12);
    const newRoute = parseCatalogId('xtremio_movies_new');
    const popular = parseCatalogId('xtremio_movies_popular');
    const search = parseCatalogId('xtremio_search_movies');

    const base = sortedOf(newRoute, items, { now });
    const byVariant = sortedOf(popular, items, { now });
    const bySelection = sortedOf(newRoute, items.filter(s => s.rating === 1), {
        source: items, selection: 'category:20', now
    });
    expect(byVariant, 'the variant did not separate the views').not.toBe(base);
    expect(bySelection, 'the selection did not separate the views').not.toBe(base);
    expect(bySelection.length, 'a category view was served the whole list').toBe(6);

    // Search over the full list is sorted `new`, which is exactly the view the
    // no-categories shelf already holds — one sort, not two.
    expect(sortedOf(search, items, { now })).toBe(base);

    expect(viewKeys(items)).toStrictEqual(['new\nall', 'popular\nall', 'new\ncategory:20']);
});

test("a new period drops the previous period's views", () => {
    const items = movies(30);
    const t0 = Date.UTC(2026, 0, 1, 12);
    sortedOf(parseCatalogId('xtremio_movies_featured'), items, { now: t0 });
    sortedOf(parseCatalogId('xtremio_movies_new'), items, { now: t0 });
    expect(viewKeys(items).length).toBe(2);

    // A list can stay cached across the boundary; the previous featured order must
    // not stay with it.
    sortedOf(parseCatalogId('xtremio_movies_featured'), items, { now: t0 + PERIOD_MS });
    expect(viewKeys(items)).toStrictEqual(['featured\nall']);
});

test("the featured shuffle still changes with the period, through the cache", () => {
    const route = parseCatalogId('xtremio_movies_featured');
    const items = movies(300);
    const t0 = Date.UTC(2026, 5, 1, 9);

    const now = sortedOf(route, items, { now: t0 }).map(s => s.stream_id);
    const later = sortedOf(route, items, { now: t0 + PERIOD_MS }).map(s => s.stream_id);
    const today = now;
    const tomorrow = later;

    // Within the period, same source: the memo must hold the order still while
    // paginating — including a day later, which used to be a different order.
    expect(sortedOf(route, items, { now: t0 + 3600_000 }).map(s => s.stream_id)).toStrictEqual(today);
    expect(
        sortedOf(route, items, { now: t0 + DAY_MS }).map(s => s.stream_id),
        'a day is now inside the period, so the order must not move'
    ).toStrictEqual(today);

    // A handful of items land on the same index by coincidence in any
    // permutation — the expected number of fixed points is 1 whatever the list
    // size — so the assertion is that the order is substantially different, not
    // that nothing coincides.
    let held = 0;
    for (let i = 0; i < today.length; i++) if (today[i] === tomorrow[i]) held++;
    expect(held, `a day later, ${held}/${today.length} items held their position`).toBeLessThan(today.length * 0.1);
});

// --- shelves with no comparator -------------------------------------------

test('an unsorted shelf is passed through and keeps no order', () => {
    // Live has no recency field and its catalog id carries no variant, so
    // catalogComparator returns null. There is no order to remember, and caching
    // an array that was never sorted would spend memory on the identity function.
    // The filter a live genre shelf does pay for is remembered separately — see
    // the selection memo below — which is why the two key spaces are separate.
    const route = parseCatalogId('xtremio_live');
    const items = [{ stream_id: 3 }, { stream_id: 1 }];
    const out = sortedCatalogItems(CATALOG_KINDS.live, route, { items, source: items, selection: 'all' });

    expect(out).toBe(items);
    expect(sortedCatalogViews.has(items)).toBe(false);
});

// --- lifetime (M-5) -------------------------------------------------------

test('a view does not keep the list it was sorted from alive', async () => {
    // The memo used to hold `source` in an entry of its own, so a list the stream
    // cache evicted stayed reachable for as long as its view did.
    const route = parseCatalogId('xtremio_movies_new');
    let list = movies(1000);
    const listRef = new WeakRef(list);
    const viewRef = new WeakRef(sortedOf(route, list));
    list = null;

    expect(await collected(listRef), 'the sorted view kept its source list reachable').toBeTruthy();
    expect(await collected(viewRef), 'the view outlived the list it was sorted from').toBeTruthy();
});

// --- through the route ----------------------------------------------------

const CATS = {
    live: [],
    movies: [{ category_id: 20, category_name: 'Action' }],
    series: [{ category_id: 30, category_name: 'Comedy' }]
};

let provided = movies(250);

function stubProvider() {
    global.fetch = async (url) => {
        const u = new URL(url);
        const action = u.searchParams.get('action');
        const categoryId = u.searchParams.get('category_id');
        let data = [];
        if (action === 'get_vod_categories') data = CATS.movies;
        else if (action === 'get_series_categories') data = CATS.series;
        else if (action === 'get_live_categories') data = CATS.live;
        else if (action === 'get_vod_streams') {
            data = categoryId ? provided.filter(s => String(s.category_id) === categoryId) : provided;
        }
        // A fresh array per response, as a parsed body is. Handing back `provided`
        // itself would let this module hold the cached list, and the eviction
        // test below could never see it collected.
        return { ok: true, status: 200, headers: { get: () => null }, json: async () => [...data] };
    };
}

function clearCaches() {
    catCache.clear();
    // The genre fallback path fetches per category, and that cache is as capable
    // of carrying a previous test's list into this one as the full-list cache is.
    categoryStreamsCache.map.clear();
    vodStreamsCache.map.clear();
    seriesStreamsCache.map.clear();
    liveStreamsCache.map.clear();
}

function cachedCategoryList(categoryId) {
    return categoryStreamsCache.get(`${accountCacheKey(CFG_ARGS)}\n${MOVIE_KIND.categoryAction}\n${categoryId}`);
}

const idsOf = shelf => shelf.metas.map(m => Number(m.id.replace('xtremio_movie_', '')));

let server;
let base;

beforeAll(async () => {
    await new Promise(resolve => { server = app.listen(0, '127.0.0.1', resolve); });
    base = `http://127.0.0.1:${server.address().port}`;
});

afterAll(async () => {
    global.fetch = realFetch;
    await new Promise(resolve => server.close(resolve));
});

async function getCatalog(id, extra) {
    const path = extra
        ? `${base}/${CFG}/catalog/XT-Movies/${id}/${encodeURIComponent(extra)}.json`
        : `${base}/${CFG}/catalog/XT-Movies/${id}.json`;
    return (await realFetch(path)).json();
}

test('paginating a shelf sorts once and pages consistently', async () => {
    stubProvider();
    clearCaches();
    provided = movies(250);

    const page1 = await getCatalog('xtremio_movies_new', 'skip=0');
    const page2 = await getCatalog('xtremio_movies_new', 'skip=100');
    const page3 = await getCatalog('xtremio_movies_new', 'skip=200');

    expect(page1.metas.length).toBe(100);
    expect(page3.metas.length).toBe(50);

    const ids = [...page1.metas, ...page2.metas, ...page3.metas].map(m => m.id);
    expect(new Set(ids).size, 'the three pages overlap or drop items').toBe(250);

    // Newest first, across the page boundaries as well as within a page.
    const added = ids.map(id => Number(id.replace('xtremio_movie_', '')));
    expect(added).toStrictEqual([...added].sort((a, b) => b - a));

    // One sorted view for the shelf, reused by all three pages. The full list is
    // cold, so the genre-less shelf was served from its first category's list.
    expect(viewKeys(cachedCategoryList(20))).toStrictEqual(['new\ncategory:20']);
});

test('search is filtered from the sorted list and returns the same items as before', async () => {
    stubProvider();
    clearCaches();
    provided = movies(250);

    // The route now sorts and then filters, where it used to filter and then
    // sort. The two commute for a total order, and this is the assertion that
    // says so on real route output rather than in the abstract.
    const searched = await getCatalog('xtremio_search_movies', 'search=Movie 01');
    const expected = movies(250)
        .filter(s => s.name.toLowerCase().includes('movie 01'))
        .sort(catalogComparator(MOVIE_KIND, 'new'))
        .map(s => `xtremio_movie_${s.stream_id}`);

    expect(expected.length, 'the fixture should match more than one title').toBeGreaterThan(1);
    expect(searched.metas.map(m => m.id)).toStrictEqual(expected);
});

test('a genre shelf and the search shelf do not serve each other', async () => {
    stubProvider();
    clearCaches();
    // Odd ids go to a category the account does not list, so a genre shelf and a
    // search select visibly different items.
    provided = movies(250).map(s => (s.stream_id % 2 ? { ...s, category_id: 21 } : s));
    const isEven = id => id % 2 === 0;

    // Search first, so the genre shelf is filtered from the same warm full list:
    // one source, and only the selection tells the two views apart.
    const warmSearch = await getCatalog('xtremio_search_movies', 'search=Movie');
    const warmGenre = await getCatalog('xtremio_movies_new', 'genre=Action');
    expect(idsOf(warmSearch).every(isEven), 'search should span both categories').toBeFalsy();
    expect(idsOf(warmGenre).every(isEven), 'the genre shelf was served the search view').toBeTruthy();
    expect(viewKeys(vodStreamsCache.get(CFG_ARGS))).toStrictEqual(['new\nall', 'new\ncategory:20']);

    // And the other way round, where the genre shelf comes from a per-category
    // fetch and the two views sit on different sources.
    clearCaches();
    const coldGenre = await getCatalog('xtremio_movies_new', 'genre=Action');
    const coldSearch = await getCatalog('xtremio_search_movies', 'search=Movie');
    expect(idsOf(coldGenre).every(isEven), 'the genre shelf was served the search view').toBeTruthy();
    expect(idsOf(coldSearch).every(isEven), 'search was served the genre view').toBeFalsy();
});

test('a list refetched after its TTL is served, not the memoised old order', async () => {
    stubProvider();
    clearCaches();
    provided = movies(10);

    const before = await getCatalog('xtremio_movies_new', 'skip=0');
    expect(before.metas.length).toBe(10);

    // The provider gains a title and the lists behind the shelf expire — both of
    // them, because a genre-less shelf resolves to the first category and is
    // served from the per-category cache when the full list is cold. The sorted
    // view is deliberately *not* touched: identity is what has to catch this, and
    // if it does not, the new title is invisible for the life of the memo.
    provided = movies(10).concat({
        stream_id: 999, name: 'Newest', category_id: 20, added: 99999, rating: 5
    });
    vodStreamsCache.map.clear();
    categoryStreamsCache.map.clear();

    const after = await getCatalog('xtremio_movies_new', 'skip=0');
    expect(after.metas.length).toBe(11);
    expect(after.metas[0].id, 'served a sorted view of the old list').toBe('xtremio_movie_999');
});

// --- L-11: the key is what was selected, not what was asked for -----------

test('a genre that search ignores does not mint a view per distinct string', async () => {
    stubProvider();
    clearCaches();
    provided = movies(250);

    // What the audit reproduced: 64 searches, each with a different ignored genre,
    // filled a cache every account shared with sorts of one list.
    for (let i = 0; i < 20; i++) {
        const page = await getCatalog('xtremio_search_movies', `search=Movie&genre=ignored-${i}`);
        expect(page.metas.length).toBe(100);
    }
    expect(viewKeys(vodStreamsCache.get(CFG_ARGS))).toStrictEqual(['new\nall']);
});

test('a kind with no categories holds one view whatever genre is sent, shared with search', async () => {
    const listed = CATS.movies;
    CATS.movies = [];
    try {
        stubProvider();
        clearCaches();
        provided = movies(250);

        // The degraded shelf serves the full list for any genre, advertised or not.
        for (const extra of ['genre=Action', 'genre=anything-at-all', `genre=${'x'.repeat(40)}`]) {
            const page = await getCatalog('xtremio_movies_new', extra);
            expect(page.metas.length, `${extra} should serve the full list`).toBe(100);
        }
        expect((await getCatalog('xtremio_movies_new')).metas.length).toBe(100);
        expect((await getCatalog('xtremio_search_movies', 'search=Movie')).metas.length).toBe(100);

        expect(viewKeys(vodStreamsCache.get(CFG_ARGS))).toStrictEqual(['new\nall']);
    } finally {
        CATS.movies = listed;
    }
});

// --- M-5 through the route ------------------------------------------------

test('evicting a stream list releases it, sorted views and all', async () => {
    stubProvider();
    clearCaches();
    provided = movies(2000);

    await getCatalog('xtremio_search_movies', 'search=Movie');
    await getCatalog('xtremio_movies_popular', 'genre=Action');
    const listRef = new WeakRef(vodStreamsCache.get(CFG_ARGS));
    expect(viewKeys(listRef.deref())).toStrictEqual(['new\nall', 'popular\ncategory:20']);

    // What the stream cache does to stay within CACHE_MAX_STREAM_MB.
    vodStreamsCache.map.clear();
    expect(
        await collected(listRef),
        'an evicted list stayed reachable — the stream cache bound no longer bounds memory'
    ).toBeTruthy();
});

// --- L-13: search pages past its first 100 matches -------------------------

test('a search paginates with skip, without overlap and in one order', async () => {
    // The manifest now declares `skip` on the search catalogs, which is what makes
    // Stremio send it. This is the other half: the route honouring it.
    stubProvider();
    clearCaches();
    provided = movies(250);

    const pages = [];
    for (const skip of [0, 100, 200]) {
        pages.push(await getCatalog('xtremio_search_movies', `search=Movie&skip=${skip}`));
    }
    expect(pages.map(p => p.metas.length)).toStrictEqual([100, 100, 50]);

    const ids = pages.flatMap(idsOf);
    expect(new Set(ids).size, 'the pages overlap or drop matches').toBe(250);
    expect(ids, 'newest first across page boundaries').toStrictEqual([...ids].sort((a, b) => b - a));
});

// --- the selection memo (audit Perf) ---------------------------------------
//
// The sort was memoised but the filter that fed it was not, so every page of a
// genre shelf re-ran a filter over the whole list to produce items the memo was
// about to discard. The filter's result depends only on the source and the
// selection — not on the variant, and not on the day — so it is remembered under
// the selection, beside the sorted orders rather than among them.

test('a filtered selection is remembered apart from any order', () => {
    const source = movies(5);
    const items = source.filter(s => s.stream_id % 2 === 0);

    expect(cachedCatalogSelection(source, 'category:20')).toBeNull();
    expect(
        rememberCatalogSelection(source, 'category:20', items),
        'it returns what it stored, so a call site can do both in one expression'
    ).toBe(items);
    expect(cachedCatalogSelection(source, 'category:20')).toBe(items);

    // Scoped to the selection, not to the source as a whole.
    expect(cachedCatalogSelection(source, 'category:21')).toBeNull();
    // And kept out of the sorted-view key space, which a selection could collide
    // with: a live selection contains the same separator a view key uses.
    expect(viewKeys(source)).toStrictEqual([]);
});

test('cachedCatalogSelection creates nothing when there is none', () => {
    // It runs before the filter, on every request, so it must not be what starts
    // an entry — empty ones would make the WeakMap grow with misses.
    const source = movies(3);

    expect(cachedCatalogSelection(source, 'category:20')).toBeNull();
    expect(sortedCatalogViews.has(source)).toBe(false);
});

// Counts the filters run over one cached list without changing its identity: the
// WeakMap key has to stay the very array the list cache holds.
function countFilters(list) {
    const calls = { n: 0 };
    const real = Array.prototype.filter;
    Object.defineProperty(list, 'filter', {
        configurable: true,
        value(...args) { calls.n++; return real.apply(this, args); }
    });
    return calls;
}

const viewKeyFor = (id, selection) => catalogViewKey(parseCatalogId(id), selection);
// Warming the full list is a search request, which leaves a sorted view of its own.
const SEARCH_VIEW = () => viewKeyFor('xtremio_search_movies', 'all');

test('a genre shelf filters once, whatever is asked of it afterwards', async () => {
    stubProvider();
    clearCaches();
    provided = movies(250);

    await getCatalog('xtremio_search_movies', 'search=Movie');
    const full = vodStreamsCache.get(CFG_ARGS);
    expect(full, 'the full list should be warm').toBeTruthy();
    const filters = countFilters(full);

    const page1 = await getCatalog('xtremio_movies_new', 'genre=Action&skip=0');
    const page2 = await getCatalog('xtremio_movies_new', 'genre=Action&skip=100');
    // A different variant is a different order over the same filtered selection,
    // which is exactly why the two are remembered separately.
    const page3 = await getCatalog('xtremio_movies_popular', 'genre=Action&skip=0');

    expect(page1.metas.length).toBe(100);
    expect(page2.metas.length).toBe(100);
    expect(page3.metas.length).toBe(100);
    expect(
        filters.n,
        `the whole list was filtered ${filters.n} times for three pages of one selection`
    ).toBe(1);
    expect(viewKeys(full).slice().sort()).toStrictEqual([
        SEARCH_VIEW(),
        viewKeyFor('xtremio_movies_new', 'category:20'),
        viewKeyFor('xtremio_movies_popular', 'category:20')
    ].sort());
});

test('a refetched list is filtered again, not answered from the old selection', async () => {
    stubProvider();
    clearCaches();
    provided = movies(250);

    await getCatalog('xtremio_search_movies', 'search=Movie');
    const first = vodStreamsCache.get(CFG_ARGS);
    const filters = countFilters(first);
    await getCatalog('xtremio_movies_new', 'genre=Action');
    await getCatalog('xtremio_movies_new', 'genre=Action');
    expect(filters.n).toBe(1);

    // A refetch replaces the array, and identity is what invalidates the memo.
    vodStreamsCache.map.clear();
    provided = movies(120);
    await getCatalog('xtremio_search_movies', 'search=Movie');
    const second = vodStreamsCache.get(CFG_ARGS);
    expect(second, 'the test needs a genuinely new array').not.toBe(first);

    const refilters = countFilters(second);
    const page = await getCatalog('xtremio_movies_new', 'genre=Action');
    expect(refilters.n, 'the new list has to be filtered on its own').toBe(1);
    expect(page.metas.length).toBe(100);
    expect(filters.n, 'and the old array was not touched again').toBe(1);
});

test('the selection memo does not mask the empty-category fallback', async () => {
    // Load-bearing: a warm full list serves a genre only when it has items for it,
    // because a provider has answered the unscoped call with a list missing a
    // category its scoped call returns. An empty filter result is never
    // remembered, so the fallback is reached again on the next request rather
    // than answered from a remembered nothing.
    const listed = CATS.movies;
    CATS.movies = [...listed, { category_id: 21, category_name: 'Drama' }];
    try {
        stubProvider();
        clearCaches();
        provided = movies(250);

        await getCatalog('xtremio_search_movies', 'search=Movie');
        const full = vodStreamsCache.get(CFG_ARGS);
        const filters = countFilters(full);

        await getCatalog('xtremio_movies_new', 'genre=Drama');
        await getCatalog('xtremio_movies_new', 'genre=Drama');

        expect(filters.n, 'a category with nothing in the warm list is re-checked').toBe(2);
        expect(cachedCatalogSelection(full, 'category:21')).toBeNull();
        expect(viewKeys(full), 'no order was kept for it either').toStrictEqual([SEARCH_VIEW()]);
    } finally {
        CATS.movies = listed;
    }
});
