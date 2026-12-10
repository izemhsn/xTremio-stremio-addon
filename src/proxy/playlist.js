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
// playlist said the target was — see HLS_PLAYLIST_URI_TAGS — and the proxy route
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

// URI="..." appears on EXT-X-KEY, EXT-X-MAP, EXT-X-MEDIA, EXT-X-PART and
// friends; those are sub-resources exactly like segment lines and leak the
// same credentials if left alone.
//
// URI must be a whole attribute name: it starts right after the tag's ':' or
// after a ','. Without that boundary the pattern also matched the end of other
// attributes such as X-ASSET-URI on an EXT-X-DATERANGE ad marker, tried to
// proxy the ad server, and refused the whole playlist.
// Spaces after the boundary are allowed: invalid HLS, but sloppy panels write
// them, and a URI attribute missed here reaches the player with its credentials.
// Group 1 is the boundary (kept as is), group 2 the URI.
const HLS_URI_ATTR = /([:,]\s*)URI="([^"]*)"/gi;

// Client attributes that also hold a link, such as X-ASSET-URI and
// X-ASSET-LIST on an EXT-X-DATERANGE ad marker. Optional links: one on the
// provider's own origin is proxied like any other, because it can carry the
// account's credentials; one elsewhere (an ad server) is left as it is, and
// does not refuse the playlist the way a real URI the proxy will not sign does.
// Group 1 is the boundary, group 2 the attribute name, group 3 the link.
const HLS_OPTIONAL_URI_ATTR = /([:,]\s*)(X-[A-Z0-9-]*-URI|X-ASSET-LIST)="([^"]*)"/gi;
// An interstitial asset (X-ASSET-URI) is an HLS playlist; the others are not
// known to be, so they are relayed as bytes, where the sniff refuses a playlist.
const HLS_OPTIONAL_PLAYLIST_ATTRS = /^X-ASSET-URI$/i;

// Which lines name a *playlist* rather than a segment or a key. The distinction
// is carried into the signed link, because the route that later fetches the
// target cannot recover it: a variant playlist need not end in .m3u8 and is
// routinely served as text/plain, and one relayed as if it were a segment goes
// to the player unrewritten, credentials and all.
// HLS states it unambiguously here instead. EXT-X-MEDIA and EXT-X-RENDITION-
// REPORT name Media Playlists, EXT-X-I-FRAME-STREAM-INF an I-frame playlist,
// and the URI *line* following an EXT-X-STREAM-INF is a Variant Stream's
// playlist. Every other URI — EXT-X-KEY, EXT-X-MAP, EXT-X-PART, a plain segment
// line — is a segment or a key, and must keep its Range support.
const HLS_PLAYLIST_URI_TAGS = /^#EXT-X-(MEDIA|I-FRAME-STREAM-INF|RENDITION-REPORT)[:\s]/i;
const HLS_STREAM_INF_TAG = /^#EXT-X-STREAM-INF[:\s]/i;

// A complete playlist: the player fetches it once and never reloads it, so the
// links in it must last the whole film. ENDLIST says no more segments will be
// added; PLAYLIST-TYPE:VOD says the playlist will never change.
const HLS_COMPLETE_PLAYLIST = /^\s*#EXT-X-(ENDLIST|PLAYLIST-TYPE:VOD)\b/im;

// `toProxyUrl` maps one absolute upstream URL to a URL on this server.
// Anything that will not resolve, or is not http(s), is left untouched rather
// than dropped: a malformed line is the provider's business, and removing it
// would silently corrupt the playlist.
// `toProxyUrl` may be async — the mapper used in production resolves DNS to
// check the target before signing it — so this is async throughout.
//
// How many links a rewrite maps between yields to the event loop.
const REWRITE_YIELD_EVERY = 256;

// Whether a tag line can hold a link attribute at all; see rewriteUriAttrs.
const HAS_LINK_ATTR = /URI=|X-ASSET-LIST=/i;

// String.replace for an async replacer: replace() cannot await, so the matches
// are walked by hand. `scanner` must be a global regex; it is reset first.
async function replaceAsync(text, scanner, replacer) {
    scanner.lastIndex = 0;
    const parts = [];
    let cursor = 0;
    let match;
    while ((match = scanner.exec(text)) !== null) {
        parts.push(text.slice(cursor, match.index), await replacer(match));
        cursor = match.index + match[0].length;
    }
    parts.push(text.slice(cursor));
    return parts.join('');
}

// `toProxyUrl(url, playlist, { longLived })`: `playlist` says the target is a
// nested playlist; `longLived` says the player will keep the link without
// reloading this playlist, so it needs the long lifetime (see
// HLS_LONG_SIGNATURE_TTL_MS).
async function rewriteHlsPlaylist(text, baseUrl, toProxyUrl, { deadline = null } = {}) {
    const complete = HLS_COMPLETE_PLAYLIST.test(text);
    let mappedCount = 0;
    // `optional`: a refused target is left as it is (null) instead of refusing
    // the playlist; see HLS_OPTIONAL_URI_ATTR.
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
        if (mapped || optional) return mapped;
        // The mapper refused this target. Leaving the line would hand the player
        // the provider's credential-bearing URL, and dropping it is unsafe (a
        // dropped EXT-X-KEY URI makes encrypted segments look plaintext), so the
        // whole playlist is refused.
        const err = new Error('playlist names a target this server will not proxy');
        err.code = 'PLAYLIST_TARGET_REFUSED';
        throw err;
    };

    // The link attributes on one tag line: real URI attributes first, then the
    // optional client ones (HLS_OPTIONAL_URI_ATTR) on the result. The two
    // patterns cannot match the same attribute. The scanners are this call's
    // own: awaiting mid-scan, a shared one could have its lastIndex moved by a
    // concurrent rewrite.
    const uriScanner = new RegExp(HLS_URI_ATTR.source, HLS_URI_ATTR.flags);
    const optionalScanner = new RegExp(HLS_OPTIONAL_URI_ATTR.source, HLS_OPTIONAL_URI_ATTR.flags);
    const rewriteUriAttrs = async (body, playlist) => {
        // Most tag lines (#EXTINF, #EXT-X-TARGETDURATION...) name no link.
        if (!HAS_LINK_ATTR.test(body)) return body;
        const withUris = await replaceAsync(body, uriScanner, async ([whole, boundary, raw]) => {
            const mapped = await mapUri(raw, playlist);
            return mapped ? `${boundary}URI="${mapped}"` : whole;
        });
        return replaceAsync(withUris, optionalScanner, async ([whole, boundary, name, raw]) => {
            const mapped = await mapUri(raw, HLS_OPTIONAL_PLAYLIST_ATTRS.test(name), { optional: true });
            return mapped ? `${boundary}${name}="${mapped}"` : whole;
        });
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
    for (let i = 0; i < lines.length; i += 2) {
        const body = lines[i];
        const eol = lines[i + 1] || '';

        if (!body.trim()) {
            out.push(body + eol);
            continue;
        }
        // trimStart, not startsWith alone: a tag with spaces in front of it is
        // still a tag. Read as a URI, it would resolve to the playlist's own URL
        // plus a fragment and replace the tag with a proxy link.
        const tag = body.trimStart();
        if (tag.startsWith('#')) {
            // Which tag it is is read from `tag` too: the patterns start with ^#,
            // so on the indented line they never matched, and a variant named by
            // an indented STREAM-INF was signed as a segment.
            out.push(await rewriteUriAttrs(body, HLS_PLAYLIST_URI_TAGS.test(tag)) + eol);
            if (HLS_STREAM_INF_TAG.test(tag)) nextUriIsPlaylist = true;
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
