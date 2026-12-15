// Signing, encrypting and rewriting HLS playlists for the proxy.
//
// Deliberately knows nothing about DNS, the SSRF guard or Express.
// rewriteHlsPlaylist takes its `toProxyUrl` mapper as an argument, and the
// production mapper — which vets a target before signing it — is built in
// relay.js, next door, with the guard. That is what keeps this module a leaf.
const crypto = require('node:crypto');

const {
    HLS_ENC_KEY,
    HLS_MAC_KEY,
    GCM_IV_BYTES,
    GCM_TAG_BYTES,
    timingSafeEqualString
} = require('../config/token.js');

// --- HLS playlist proxying -------------------------------------------------
//
// An Xtream playlist names its segments by absolute URLs with the account's
// credentials in the path, so playlists are rewritten: every URI becomes a link
// back through this server. Each link's target is HMAC-signed (its own key, and an
// `hls:` prefix) so the proxy is not an open relay, and encrypted so the
// credentials cannot be read from a query string in a log. The signature and the
// GCM associated data both cover the config token and an expiry, so a link is
// bound to one account and dies. None of the signed fields can contain a `:`, so
// concatenating them is unambiguous.
//
// Two lifetimes, because players hold links in two ways. A segment in a live
// media playlist only needs to last until the next reload, which brings a fresh
// link, so it gets the short one. A link the player keeps without reloading its
// parent needs to last the whole viewing: a variant playlist named by a master
// playlist (fetched once, then the variant is reloaded for as long as the
// channel plays), and every link in a complete VOD playlist (fetched once, then
// played for the length of the film). Those get the long one; with the short
// one, playback stopped after an hour.
const HLS_SIGNATURE_TTL_MS = Math.max(60 * 1000, Number(process.env.HLS_SIGNATURE_TTL_MS) || 60 * 60 * 1000);
const HLS_LONG_SIGNATURE_TTL_MS = Math.max(
    HLS_SIGNATURE_TTL_MS,
    Number(process.env.HLS_LONG_SIGNATURE_TTL_MS) || 24 * 60 * 60 * 1000
);

function signHlsTarget(payload, configToken = '', expiresAt = 0) {
    return crypto.createHmac('sha256', HLS_MAC_KEY)
        .update(`hls:${configToken}:${expiresAt}:${payload}`)
        .digest('base64url');
}

// The same three fields the MAC covers, in the same order, bound to the
// ciphertext instead of concatenated with it. `expiresAt` is stringified here
// because the query carries it as a string and the decrypt side must associate
// the identical bytes.
function hlsTargetAad(configToken, expiresAt) {
    return Buffer.from(`hls:${configToken}:${expiresAt}`, 'utf8');
}

// The plaintext is one kind byte and then the URL. The kind is what the
// playlist said the target was — see PLAYLIST_URI_TAGS — and the proxy route
// needs it before the body arrives: a nested playlist must be buffered and
// rewritten in turn, while a segment must keep its Range support and stream.
// It rides inside the ciphertext rather than beside it as another query field,
// so it is covered by the GCM tag and the MAC with nothing further to sign.
const HLS_KIND_PLAYLIST = 'p';
const HLS_KIND_SEGMENT = 's';

function encodeHlsTarget(absoluteUrl, configToken = '', now = Date.now(), playlist = false, longLived = false) {
    const expiresAt = now + (longLived ? HLS_LONG_SIGNATURE_TTL_MS : HLS_SIGNATURE_TTL_MS);
    const iv = crypto.randomBytes(GCM_IV_BYTES);
    const cipher = crypto.createCipheriv('aes-256-gcm', HLS_ENC_KEY, iv);
    cipher.setAAD(hlsTargetAad(configToken, String(expiresAt)));
    const plaintext = (playlist ? HLS_KIND_PLAYLIST : HLS_KIND_SEGMENT) + absoluteUrl;
    const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
    // iv | tag | ciphertext in one field: the lengths are fixed, so the decrypt
    // side slices rather than splitting, and the payload stays a single
    // separator-free base64url string the way the signed string requires.
    const payload = Buffer.concat([iv, cipher.getAuthTag(), ciphertext]).toString('base64url');
    return { u: payload, s: signHlsTarget(payload, configToken, expiresAt), e: String(expiresAt) };
}

// Returns `{ url, playlist }` only when the signature verifies for this config
// token and the expiry has not lapsed, so a caller cannot point this server at a
// host of their choosing even holding a valid config token of their own.
function decodeHlsTarget(payload, signature, expiry, configToken = '', now = Date.now()) {
    if (typeof payload !== 'string' || typeof signature !== 'string') return null;
    if (payload.length > 4096) return null;

    // Parsed strictly: `Number('12e9')` and `Number(' 12 ')` both succeed, and
    // an expiry that round-trips differently to the string that was signed
    // would verify against a value it does not equal.
    const expiresAt = typeof expiry === 'string' && /^\d{1,15}$/.test(expiry) ? Number(expiry) : NaN;
    if (!Number.isSafeInteger(expiresAt)) return null;

    // Signature first, then the clock, then the decrypt: the MAC is the cheapest
    // of the three and rejects a forged link before any key schedule is set up,
    // the same order the config token uses.
    if (!timingSafeEqualString(signHlsTarget(payload, configToken, expiry), signature)) return null;
    if (expiresAt <= now) return null;

    try {
        const raw = Buffer.from(payload, 'base64url');
        // Strictly greater: the nonce and tag alone are a well-formed payload
        // carrying an empty URL, which no minting path produces.
        if (raw.length <= GCM_IV_BYTES + GCM_TAG_BYTES) return null;
        const decipher = crypto.createDecipheriv(
            'aes-256-gcm',
            HLS_ENC_KEY,
            raw.subarray(0, GCM_IV_BYTES),
            { authTagLength: GCM_TAG_BYTES }
        );
        decipher.setAuthTag(raw.subarray(GCM_IV_BYTES, GCM_IV_BYTES + GCM_TAG_BYTES));
        decipher.setAAD(hlsTargetAad(configToken, expiry));
        const plaintext = Buffer.concat([
            decipher.update(raw.subarray(GCM_IV_BYTES + GCM_TAG_BYTES)),
            decipher.final()
        ]).toString('utf8');

        const kind = plaintext[0];
        if (kind !== HLS_KIND_PLAYLIST && kind !== HLS_KIND_SEGMENT) return null;

        const url = new URL(plaintext.slice(1));
        if (!['http:', 'https:'].includes(url.protocol)) return null;
        return { url: url.toString(), playlist: kind === HLS_KIND_PLAYLIST };
    } catch {
        return null;
    }
}

const HLS_CONTENT_TYPES = /^(application\/(vnd\.apple\.mpegurl|x-mpegurl)|audio\/(mpegurl|x-mpegurl))/i;

// The extension is the hint that matters: providers commonly return
// text/plain or octet-stream for a playlist, so content-type alone would miss
// them — and a missed playlist is relayed verbatim, with the provider's
// credential-bearing URLs still in the body. `hlsTargetExt` is what supplies an
// extension on the sub-resource route, where the request carries no file name.
// A body that then turns out not to be a playlist is refused rather than
// rewritten; see the EXTM3U check in relayUpstream.
function looksLikePlaylist(ext, contentType) {
    if (String(ext || '').toLowerCase() === 'm3u8') return true;
    return HLS_CONTENT_TYPES.test(String(contentType || ''));
}

// What the sub-resource route should expect of a signed target, decided before
// any of the body arrives — it has to be, because the streaming path forwards
// Range and relays bytes through untouched.
//
// Two things say "playlist" ahead of the body. The capability itself, when the
// URI sat on a tag that can only name one, is the reliable half: it comes from
// the playlist's own structure rather than from anything the provider labelled.
// A path ending in .m3u8 covers the rest — a playlist reached by a link this
// server did not mint, or one whose tag context said nothing.
//
// Sniffing the body for #EXTM3U is deliberately not a third signal here. The
// decision has to be made before reading anything, and the alternative to a
// playlist on this route is a segment that may be gigabytes; buffering one to
// find out is exactly what the streaming path exists to avoid.
const PLAYLIST_PATH_EXT = /\.m3u8?$/i;

// Every HLS playlist starts with this tag; the spec requires it on the first
// line. A byte-order mark and leading blank lines are tolerated because real
// panels emit both.
const HLS_BODY_PREFIX = /^\uFEFF?\s*#EXTM3U/;

// How much of a body has to be in hand to test that prefix: a byte-order mark
// and a few blank lines, and no more — this is read before anything is relayed.
const HLS_SNIFF_BYTES = 64;

function hlsTargetExt(target) {
    if (target.playlist) return 'm3u8';
    // Parsed by decodeHlsTarget already, so this cannot throw.
    return PLAYLIST_PATH_EXT.test(new URL(target.url).pathname) ? 'm3u8' : null;
}

// Playlists are kilobytes; anything far larger is not one. Bounded because the
// rewrite has to buffer the whole body, unlike the streaming path.
const MAX_PLAYLIST_BYTES = 4 * 1024 * 1024;

// --- Reading a tag line ------------------------------------------------------
//
// A tag line is "#NAME" or "#NAME:attribute-list", and the list is NAME=VALUE
// pairs separated by commas, where a quoted value may itself hold commas. Read
// once into that shape, every decision below is a lookup by name, rather than a
// set of patterns each guessing where an attribute starts. (They guessed wrong:
// URI="..." also matched the end of X-ASSET-URI, an unquoted URI= was missed and
// reached the player with its credentials, and an indented tag went
// unrecognised.)

// The tag's name, upper-cased ("EXT-X-STREAM-INF"), and its attributes.
// Indentation is allowed, as real panels send it.
function readTag(line) {
    const name = /^#([A-Z0-9-]+)/i.exec(line.trimStart())?.[1].toUpperCase() || '';
    const colon = line.indexOf(':');
    return { name, attributes: colon < 0 ? [] : readAttributes(line, colon + 1) };
}

// Each attribute as { name, start, end, quoted }, where start and end bound its
// value in `line` without the quotes, so a rewrite replaces only the value and
// every other byte stays as the provider wrote it. Lenient where real panels
// are sloppy, because an attribute it fails to see stays in the line as
// written, credentials and all: a space separates attributes as well as a
// comma ("METHOD=AES-128 URI=..."), a value may be unquoted, a quote may never
// be closed (the value runs to the end of the line), and the next attribute
// may follow a closing quote directly. Anything that is not NAME=VALUE, such as
// EXTINF's duration, is skipped.
function readAttributes(line, from) {
    const isSeparator = (c) => c === ',' || c === ' ' || c === '\t';
    const attributes = [];
    let i = from;
    while (i < line.length) {
        while (i < line.length && isSeparator(line[i])) i++;
        let nameEnd = i;
        while (nameEnd < line.length && line[nameEnd] !== '=' && !isSeparator(line[nameEnd])) nameEnd++;
        if (line[nameEnd] !== '=') {
            i = nameEnd;
            continue;
        }
        const name = line.slice(i, nameEnd);
        const quoted = line[nameEnd + 1] === '"';
        const start = nameEnd + (quoted ? 2 : 1);
        let end;
        if (quoted) {
            end = line.indexOf('"', start);
            if (end < 0) end = line.length;
            i = end + 1;
        } else {
            end = start;
            while (end < line.length && !isSeparator(line[end])) end++;
            i = end;
        }
        attributes.push({ name, start, end, quoted });
    }
    return attributes;
}

// Whether an attribute holds a link the player would fetch, by its name. URI is
// the spec's own, on EXT-X-KEY, EXT-X-MAP, EXT-X-MEDIA, EXT-X-PART and friends:
// sub-resources exactly like segment lines, which leak the same credentials if
// left alone. Any other name ending in -URI is a link too, and so is
// X-ASSET-LIST: EXT-X-CONTENT-STEERING's SERVER-URI, an ad marker's
// X-ASSET-URI, and whatever comes next. Those are optional: one on the
// provider's own origin is proxied like any other, because it can carry the
// account's credentials; one elsewhere (a steering or ad server) is left as it
// is, and does not refuse the playlist the way a real URI the proxy will not
// sign does.
function linkKindOf(attributeName) {
    const name = attributeName.toUpperCase();
    if (name === 'URI') return 'required';
    if (name === 'X-ASSET-LIST' || /^[A-Z0-9-]+-URI$/.test(name)) return 'optional';
    return null;
}

// Which links name a *playlist* rather than a segment or a key. The distinction
// is carried into the signed link, because the route that later fetches the
// target cannot recover it: a variant playlist need not end in .m3u8 and is
// routinely served as text/plain, and one relayed as if it were a segment goes
// to the player unrewritten, credentials and all.
// HLS states it unambiguously instead. The URI of EXT-X-MEDIA and
// EXT-X-RENDITION-REPORT names a Media Playlist, EXT-X-I-FRAME-STREAM-INF's an
// I-frame playlist, the URI *line* after an EXT-X-STREAM-INF a Variant Stream's
// playlist, and an X-ASSET-URI an interstitial's. Every other link (EXT-X-KEY,
// EXT-X-MAP, EXT-X-PART, a plain segment line) is a segment or a key, and must
// keep its Range support; an unknown client link is relayed as bytes, where the
// sniff refuses a playlist.
const PLAYLIST_URI_TAGS = new Set(['EXT-X-MEDIA', 'EXT-X-I-FRAME-STREAM-INF', 'EXT-X-RENDITION-REPORT']);

function linkIsPlaylist(tag, attribute, kind) {
    if (kind === 'required') return PLAYLIST_URI_TAGS.has(tag.name);
    return attribute.name.toUpperCase() === 'X-ASSET-URI';
}

// A complete playlist: the player fetches it once and never reloads it, so the
// links in it must last the whole film. ENDLIST says no more segments will be
// added; PLAYLIST-TYPE:VOD says the playlist will never change.
function isCompleteTag(tag, line) {
    if (tag.name === 'EXT-X-ENDLIST') return true;
    return tag.name === 'EXT-X-PLAYLIST-TYPE'
        && line.slice(line.indexOf(':') + 1).trim().toUpperCase() === 'VOD';
}

// How many links a rewrite maps between yields to the event loop.
const REWRITE_YIELD_EVERY = 256;

// What a mapper returns for an optional link it will not proxy and that may
// stay in the playlist as it is: one on a foreign host, such as an ad server.
// Distinct from null, which refuses the playlist: an optional link on the
// provider's own origin that cannot be signed must never be left in.
const LEAVE_AS_IS = Symbol('leave the link as it is');

// `toProxyUrl` maps one absolute upstream URL to a URL on this server.
// Anything that will not resolve, or is not http(s), is left untouched rather
// than dropped: a malformed line is the provider's business, and removing it
// would silently corrupt the playlist.
// `toProxyUrl` may be async — the mapper used in production resolves DNS to
// check the target before signing it — so this is async throughout.
//
// `toProxyUrl(url, playlist, { longLived, optional })`: `playlist` says the
// target is a nested playlist; `longLived` says the player will keep the link
// without reloading this playlist, so it needs the long lifetime (see
// HLS_LONG_SIGNATURE_TTL_MS); `optional` marks a link it may leave unproxied.
async function rewriteHlsPlaylist(text, baseUrl, toProxyUrl, { deadline = null } = {}) {
    // Set once every tag has been read, below, before any link is mapped.
    let complete = false;
    let mappedCount = 0;
    // `optional`: a refused target is left as it is (null) instead of refusing
    // the playlist; see linkKindOf.
    const mapUri = async (raw, playlist, { optional = false } = {}) => {
        // Checked here rather than around the whole pass because this is the only
        // point that awaits: a timer cannot interrupt an await chain, so the loop
        // has to look. Throwing rather than emitting a partly-rewritten playlist
        // is deliberate — the un-rewritten lines are the provider's own URLs, and
        // those carry the account credentials this rewrite exists to hide.
        if (deadline !== null && Date.now() > deadline) {
            const err = new Error('playlist rewrite deadline exceeded');
            err.code = 'PLAYLIST_REWRITE_TIMEOUT';
            throw err;
        }
        // Once an origin is vetted, every await below resolves at once, so a
        // long playlist would otherwise be rewritten in one go and stall every
        // other stream on this process meanwhile. Yield now and then.
        if (++mappedCount % REWRITE_YIELD_EVERY === 0) await new Promise(resolve => setImmediate(resolve));
        const uri = String(raw).trim();
        if (!uri) return null;
        let absolute;
        try {
            absolute = new URL(uri, baseUrl);
        } catch {
            return null;
        }
        if (!['http:', 'https:'].includes(absolute.protocol)) return null;
        const mapped = await toProxyUrl(absolute.toString(), playlist, {
            longLived: playlist || complete,
            optional
        });
        // Only the mapper can say a link may stay as it is (a foreign host named
        // by an optional link). A null for an optional link means it could not
        // be signed, and on the provider's own origin it carries the credentials.
        if (mapped === LEAVE_AS_IS) return null;
        if (mapped) return mapped;
        // The mapper refused this target. Leaving the line would hand the player
        // the provider's credential-bearing URL, and dropping it is unsafe (a
        // dropped EXT-X-KEY URI makes encrypted segments look plaintext), so the
        // whole playlist is refused.
        const err = new Error('playlist names a target this server will not proxy');
        err.code = 'PLAYLIST_TARGET_REFUSED';
        throw err;
    };

    // The link attributes of one tag line, each value replaced in place by its
    // proxy link, always written quoted. Every other byte of the line is kept.
    const rewriteTagLine = async (line, tag) => {
        const parts = [];
        let cursor = 0;
        for (const attribute of tag.attributes) {
            const kind = linkKindOf(attribute.name);
            if (!kind) continue;
            const mapped = await mapUri(
                line.slice(attribute.start, attribute.end),
                linkIsPlaylist(tag, attribute, kind),
                { optional: kind === 'optional' }
            );
            if (!mapped) continue;
            // With its quotes, if it had them: an unclosed one is closed here.
            const from = attribute.quoted ? attribute.start - 1 : attribute.start;
            const to = attribute.quoted ? Math.min(attribute.end + 1, line.length) : attribute.end;
            parts.push(line.slice(cursor, from), `"${mapped}"`);
            cursor = to;
        }
        parts.push(line.slice(cursor));
        return parts.join('');
    };

    const out = [];
    // Set by an EXT-X-STREAM-INF and consumed by the next URI line, which is the
    // one place a playlist's kind is stated by position rather than by the tag
    // the URI sits on. Not cleared by the tags and comments that may sit in
    // between: the spec says the URI line follows immediately, and erring toward
    // "playlist" costs a buffered fetch, while erring the other way relays a
    // playlist to the player with the provider's credentials still in it.
    let nextUriIsPlaylist = false;

    // HLS_BODY_PREFIX lets a byte-order mark through because real panels send
    // one. RFC 8216 says a playlist must not have one, and players reject a
    // playlist whose first line is not exactly #EXTM3U, so it is dropped here.
    const lines = text.replace(/^\uFEFF/, '').split(/(\r\n|\r|\n)/);
    // Split on every line ending a player might honour, \r alone included: a
    // playlist using bare \r was read as one long tag line, so none of its
    // segment URLs were rewritten. The split keeps each ending (odd indexes),
    // and each line is written back with its own, because some players are
    // strict about the line ending.
    // Every tag is read once, up front: whether the playlist is complete decides
    // the lifetime of the links on every line, those before #EXT-X-ENDLIST too.
    // A line is a tag when it starts with '#', spaces in front allowed: read as a
    // URI, an indented tag would resolve to the playlist's own URL plus a
    // fragment and be replaced with a proxy link.
    const tags = [];
    for (let i = 0; i < lines.length; i += 2) {
        if (!lines[i].trimStart().startsWith('#')) continue;
        tags[i] = readTag(lines[i]);
        if (isCompleteTag(tags[i], lines[i])) complete = true;
    }

    for (let i = 0; i < lines.length; i += 2) {
        const body = lines[i];
        const eol = lines[i + 1] || '';

        if (!body.trim()) {
            out.push(body + eol);
            continue;
        }
        const tag = tags[i];
        if (tag) {
            out.push(await rewriteTagLine(body, tag) + eol);
            if (tag.name === 'EXT-X-STREAM-INF') nextUriIsPlaylist = true;
            continue;
        }

        const mapped = await mapUri(body, nextUriIsPlaylist);
        nextUriIsPlaylist = false;
        out.push((mapped || body) + eol);
    }
    return out.join('');
}

module.exports = {
    HLS_SIGNATURE_TTL_MS,
    LEAVE_AS_IS,
    HLS_SNIFF_BYTES,
    HLS_BODY_PREFIX,
    MAX_PLAYLIST_BYTES,
    signHlsTarget,
    encodeHlsTarget,
    decodeHlsTarget,
    looksLikePlaylist,
    hlsTargetExt,
    rewriteHlsPlaylist
};
