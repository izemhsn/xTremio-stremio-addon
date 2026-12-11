// Turning a cached list into one page of a shelf: parsing a catalog id, ordering,
// filtering, and the memo that keeps a shelf from being re-sorted per page.
//
// The memo's correctness rests on identity, not on a clock. A view is keyed by
// the array it was sorted from, in a WeakMap, so a refetch invalidates it in the
// same instant and an evicted list takes its views with it — there is no second
// TTL that could disagree with the list's own. Nothing stored in a view may hold
// a strong reference back to its list, which is why selectCatalogSource passes the
// cached array a genre shelf was filtered *from* as the token rather than the
// filtered result.
//
// CATALOG_KINDS lives in src/catalog/kinds.js: it names the loaders and the list
// caches, so it belongs with them rather than here. Everything in this file takes
// the `kind` it needs as an argument, which is what keeps this file ignorant of
// the panel.
const { titleOf } = require('../helpers.js');

// Sorted catalog views, so paginating a shelf does not re-sort the whole list per
// page. A WeakMap keyed by the cached array a view was sorted from: a refetch
// invalidates it at once, and an evicted list takes its views with it. Nothing in a
// view may hold a strong reference back to its list. Each source maps to
// `{ epoch, views, selections }`; see sortedCatalogItems.
const sortedCatalogViews = new WeakMap();

// The separator inside view and selection keys. A newline, because no variant
// and no category id can contain one, so two fields cannot shift into one.
const VIEW_KEY_SEP = '\n';


// Which kind a catalog id belongs to, and which variant. Catalog ids overlap item
// id prefixes (`xtremio_series_new`), so item ids go through typeMatchesId instead.
// Variants are an allowlist: an unknown one must be rejected, not served unsorted.
const CATALOG_VARIANTS = new Set(['new', 'popular', 'featured']);

function parseCatalogId(id) {
    const str = String(id || '');
    if (str === 'xtremio_live') return { kind: 'live', variant: null, search: false };
    if (str === 'xtremio_search_movies') return { kind: 'movies', variant: null, search: true };
    if (str === 'xtremio_search_series') return { kind: 'series', variant: null, search: true };
    for (const kind of ['movies', 'series']) {
        const prefix = `xtremio_${kind}_`;
        if (!str.startsWith(prefix)) continue;
        const variant = str.slice(prefix.length);
        return CATALOG_VARIANTS.has(variant) ? { kind, variant, search: false } : null;
    }
    return null;
}


// How long one featured order lasts. Seeded on a period rather than on the clock
// so the shuffle holds still while a client pages through it — but a day was too
// short: Stremio caches catalog pages (max-age 300,
// stale-while-revalidate 600), so for up to fifteen minutes either side of a
// boundary a paginated shelf could mix two orders. A week cuts the number of
// boundaries by 52 without making the shelf feel fixed. It does not remove the
// boundary — nothing stateless can, since the client holds pages this server has
// already forgotten — it makes it rare.
const FEATURED_PERIOD_MS = 7 * 86400000;

// The one place the period is turned into a seed. The comparator and the memo key
// must read the same function: they used to compute `Math.floor(now / 86400000)`
// separately, which is two things that have to agree and no way to notice when
// they stop — a sorted view would outlive the seed it was built from.
function featuredEpoch(now) {
    return Math.floor(now / FEATURED_PERIOD_MS);
}

// What each variant sorts by: one number per item (`keyOf`), descending or not,
// and then the item id, which makes each sort a total order, so a page does not
// depend on which source served the list. Null for an unsorted variant. Both
// catalogComparator and sortedCatalogItems read this, so their orders cannot
// differ. `now` is a parameter only for testing the featured shuffle across periods.
function catalogSortKeys(kind, variant, now = Date.now()) {
    const idOf = s => parseInt(s[kind.idField]) || 0;

    if (variant === 'new' && kind.recencyField) {
        return { idOf, keyOf: s => parseInt(s[kind.recencyField]) || 0, descending: true };
    }
    if (variant === 'popular') {
        return { idOf, keyOf: s => parseFloat(s.rating) || 0, descending: true };
    }
    if (variant === 'featured') {
        // Seeded on the period, so the shuffle holds still while paginating. The
        // seed must enter *before* the multiply: added after, it preserves order
        // and the shuffle never changed.
        const periodSeed = featuredEpoch(now);
        // Spread the seed across the word so consecutive periods differ widely.
        const dayKey = Math.imul(periodSeed, 0x9e3779b1);
        // XOR then an odd multiplier: a bijection modulo 2^31, so distinct ids
        // cannot collide.
        const hash = s => (Math.imul(idOf(s) ^ dayKey, 2654435761) & 0x7fffffff);
        return { idOf, keyOf: hash, descending: false };
    }
    return null;
}

// Two items' keys, compared in a variant's order, then by id.
function compareSortKeys(descending, keyA, keyB, idA, idB) {
    return (descending ? keyB - keyA : keyA - keyB) || idA - idB;
}

// The order as a plain comparator, for anything sorting a list itself.
function catalogComparator(kind, variant, now = Date.now()) {
    const keys = catalogSortKeys(kind, variant, now);
    if (!keys) return null;
    const { idOf, keyOf, descending } = keys;
    return (a, b) => compareSortKeys(descending, keyOf(a), keyOf(b), idOf(a), idOf(b));
}

// The lowercased title of each item in a list, memoised by the list's identity —
// the same rule as sortedCatalogViews, and for the same reason: a refetch is a
// new array, so there is no second lifetime that could disagree with the list's
// own, and an evicted list takes its titles with it. The values are plain
// strings and hold no reference back, so nothing here keeps a list alive.
//
// It sits outside CACHE_MAX_MB like the sorted views do, and for the same
// reason: what it can hold is already bounded by the list caches.
const lowerTitles = new WeakMap();

// `limit` stops the scan once that many matches are found: the route needs one
// page, and a common word would otherwise lowercase and test every title.
//
// The titles are filled in *as the scan reaches them*, not mapped up front.
// Measured on 50,000 items, a search whose term matches almost nothing scans the
// whole list and cost 3.9 ms against 1.5 ms lowercasing once — but mapping the
// whole list first turns the opposite case, the first page of a term that
// matches often, from 0.16 ms into 2.9 ms, because the scan used to stop after a
// hundred matches and would now weigh all fifty thousand. Filling on demand
// keeps that case at 0.29 ms and still leaves every later page and every repeat
// search reading strings it already has. `??` and not `||` because titleOf
// answers `''` for a title it cannot use, and that is an answer, not a miss.
function filterByName(items, search, limit = Infinity) {
    if (!search) return items;
    let titles = lowerTitles.get(items);
    if (!titles) {
        titles = new Array(items.length);
        lowerTitles.set(items, titles);
    }
    const q = search.toLowerCase();
    const found = [];
    for (let i = 0; i < items.length && found.length < limit; i++) {
        const title = titles[i] ?? (titles[i] = titleOf(items[i].name).toLowerCase());
        if (title.includes(q)) found.push(items[i]);
    }
    return found;
}

function toCatalogMetas(items, kind) {
    return items.map(s => ({
        id: `${kind.idPrefix}${s[kind.idField]}`,
        type: kind.metaType,
        // An item with no title omits the key rather than sending ''.
        name: titleOf(s.name) || undefined,
        poster: s[kind.posterField] || undefined,
        posterShape: kind.posterShape
    }));
}

// Which categories an item is filed under: `category_id`, plus `category_ids` on
// many panels. Both count, so a warm full list matches what the per-category call
// returns.
function hasCategoryIds(item) {
    return (item.category_id != null && item.category_id !== '')
        || (Array.isArray(item.category_ids) && item.category_ids.length > 0);
}

function inCategories(item, ids) {
    if (item.category_id != null && item.category_id !== '' && ids.has(String(item.category_id))) return true;
    return Array.isArray(item.category_ids) && item.category_ids.some(id => ids.has(String(id)));
}

// Items merged from several category lists, each once, first occurrence kept: an
// item filed under two categories of the same name is in both of their lists.
function uniqueById(items, idField) {
    const seen = new Set();
    return items.filter((item) => {
        const id = String(item?.[idField]);
        if (seen.has(id)) return false;
        seen.add(id);
        return true;
    });
}


// Search sorts as `new`, so its pages stay stable across refetches.
function catalogVariant(route) {
    return route.search ? 'new' : route.variant;
}

// Under one source, a sorted view is keyed by variant and by `selection` — never
// by the request's genre string, which would be an unbounded key space. Account
// and kind are implied by the source. `variant` never contains a newline, so the
// selection cannot shift into it.
function catalogViewKey(route, selection) {
    return `${catalogVariant(route)}${VIEW_KEY_SEP}${selection}`;
}

// This period's memo for `source`, or null when there is none and `create` is
// false. A list that stays cached across a period boundary must not keep the
// previous period's views alongside the new ones, and featuredEpoch is the same
// function the comparator seeds from, so the two cannot disagree about when the
// order changed.
//
// `views` holds sorted orders, keyed by variant and selection; `selections` holds
// the filtered arrays those orders were computed from, keyed by selection alone —
// two key spaces that must not share a map, since a selection can itself contain
// the separator. A filtered selection does not depend on the period, but it costs
// one filter to let both live and die together.
function catalogMemoFor(source, epoch, create) {
    let entry = sortedCatalogViews.get(source);
    if (!entry || entry.epoch !== epoch) {
        if (!create) return null;
        entry = { epoch, views: new Map(), selections: new Map() };
        sortedCatalogViews.set(source, entry);
    }
    return entry;
}

// The items a genre shelf resolved to last time, or null — consulted *before* the
// filter that would produce them, and creating nothing. Filtering is the expensive
// half of a genre shelf and its result depends only on the source and the
// selection, so only the sort was being saved while the filter ran on every page.
// Keyed apart from the sorted views because it outlives all of them:
// three variants over one selection share one filtered array.
function cachedCatalogSelection(source, selection, now = Date.now()) {
    const memo = catalogMemoFor(source, featuredEpoch(now), false);
    return (memo && memo.selections.get(selection)) || null;
}

// Remembers a filtered selection and returns it, so a call site can do both in the
// expression that returns. Only ever called with the result of a filter, so it
// cannot store the source array back into its own memo.
function rememberCatalogSelection(source, selection, items, now = Date.now()) {
    catalogMemoFor(source, featuredEpoch(now), true).selections.set(selection, items);
    return items;
}

// The sorted view of one shelf, memoised against the identity of the list it was
// derived from (see sortedCatalogViews). Returns `items` untouched when the
// variant has no comparator — the live shelf and any unsorted kind — since there
// is no order to remember; the filter that produced those items is remembered
// separately, above.
function sortedCatalogItems(kind, route, { items, source, selection }, now = Date.now()) {
    const keys = catalogSortKeys(kind, catalogVariant(route), now);
    if (!keys) return items;

    const views = catalogMemoFor(source, featuredEpoch(now), true).views;
    const key = catalogViewKey(route, selection);
    const hit = views.get(key);
    if (hit) return hit;

    // Each item's keys are worked out once, not once per comparison: a sort
    // makes n log n comparisons, and parsing fields inside each one made a
    // 100k-item list take about half a second, blocking every other request.
    // The keys sit in number arrays and positions are sorted, not objects: one
    // object per item cost nearly as much as the parsing it saved. A plain
    // array of positions keeps the sort stable, so ties keep input order.
    const { idOf, keyOf, descending } = keys;
    const sortKeys = new Float64Array(items.length);
    const ids = new Float64Array(items.length);
    const order = new Array(items.length);
    for (let i = 0; i < items.length; i++) {
        sortKeys[i] = keyOf(items[i]);
        ids[i] = idOf(items[i]);
        order[i] = i;
    }
    order.sort((a, b) => compareSortKeys(descending, sortKeys[a], sortKeys[b], ids[a], ids[b]));
    const sorted = order.map(i => items[i]);
    views.set(key, sorted);
    return sorted;
}

module.exports = {
    sortedCatalogViews,
    VIEW_KEY_SEP,
    parseCatalogId,
    FEATURED_PERIOD_MS,
    featuredEpoch,
    catalogComparator,
    filterByName,
    toCatalogMetas,
    hasCategoryIds,
    inCategories,
    uniqueById,
    catalogViewKey,
    cachedCatalogSelection,
    rememberCatalogSelection,
    sortedCatalogItems
};
