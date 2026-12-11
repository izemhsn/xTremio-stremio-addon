// Does this panel exist, and do these credentials work there?
//
// Three rules here are about not sending a password somewhere it should not go.
// A typed `https://` is never moved onto http: there is no http retry
// when https fails, and a `server_info` naming http is ignored for that
// connection. No scheme at all means https is tried *first*, because
// normalizeUrl assumes http and the old order put the password on the wire in
// cleartext before anything had tried the panel's TLS port. And the attempt at a
// scheme the user did not type is a guess, so it carries the shorter probe
// deadline — most panels are http-only, and one behind a firewalled 443 would
// otherwise make every scheme-less /configure wait the full deadline.
//
// A `server_info` origin is adopted only after credentialsWorkAt confirms the
// credentials there. A panel reporting its internal address used to
// get "Connected!" and an install link whose every catalog was empty.
const { parseHttpUrl, buildXtremioApiUrl } = require('../helpers.js');
const { safeFetch, discardBody } = require('../net/safe-fetch.js');
const { readJsonCapped } = require('../net/read-capped.js');
const { panelHostAllowed, hostnameOf } = require('./panel-allowlist.js');

function schemeOf(url) {
    return String(url || '').startsWith('https:') ? 'https' : 'http';
}

// How long /configure waits for a panel to answer. The probe deadline covers an
// attempt at a scheme the user did not type, which is a guess and must not cost
// the whole wait; see validateXtremioCredentials.
const CONFIGURE_TIMEOUT_MS = 15000;
const CONFIGURE_PROBE_TIMEOUT_MS = 6000;

// With no scheme typed, https is tried first. When it answers but not as a
// panel (an HTML page, JSON with no user_info), http is not tried: the same
// password would go again in cleartext past a server that already answered,
// and some panels answer a wrong password exactly that way. Because a wrong
// password looks the same, the message names both causes: pointing only at
// http would send a user with a typo to retype it over cleartext.
const HTTPS_PROBE_NOT_A_PANEL = 'This server\'s https address did not answer as an Xtream panel, ' +
    'or did not accept these credentials. Check the username and password; ' +
    'if your panel uses http, enter the address starting with http:// instead.';

// An https -> http move is baked into the token, so it is reported to the user.
function describeDowngrade(requested, finalUrl, source) {
    if (schemeOf(requested) !== 'https' || schemeOf(finalUrl) !== 'http') return null;
    return { from: 'https', to: 'http', source };
}

// The URL a provider names for itself in `server_info`, or null unless the fields
// form a bare http(s) origin; they have arrived with the port already in `url`, or
// a trailing slash.
function serverInfoOrigin(si) {
    if (!si || !si.url) return null;
    const proto = si.server_protocol || 'http';
    // https takes its port from https_port alone; borrowing `port` gave
    // https://host:80.
    const port = proto === 'https' ? si.https_port : si.port;
    let parsed;
    try {
        parsed = new URL(port ? `${proto}://${si.url}:${port}` : `${proto}://${si.url}`);
    } catch {
        return null;
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    if (parsed.pathname !== '/' || parsed.search || parsed.hash || parsed.username || parsed.password) return null;
    return parsed.origin;
}

// Whether these credentials work at `origin`: the same player_api call the check
// below makes, answered with auth=1. Never throws — any failure, a refusal by the
// SSRF guard included, is simply "no".
async function credentialsWorkAt(origin, username, password) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), CONFIGURE_TIMEOUT_MS);
    try {
        const res = await safeFetch(buildXtremioApiUrl({ serverUrl: origin, username, password }), { signal: controller.signal });
        const json = await readJsonCapped(res, 'credential check', 1024 * 1024);
        return json?.user_info?.auth === 1;
    } catch {
        return false;
    } finally {
        clearTimeout(timer);
    }
}

async function validateXtremioCredentials(serverUrl, username, password) {
    // Read once, here, through the same parser every panel request's URL comes
    // from (parseHttpUrl), because everything below assumes the URL parses,
    // including the log line in the catch block. A URL like `http://bad host:8080`,
    // or one with another scheme (`ftp://...`, which used to become a request to
    // a host called "ftp"), gets a clear message instead. If `base` parses,
    // `httpsBase` does too: swapping the scheme cannot make a URL unparseable.
    const parsed = parseHttpUrl(serverUrl);
    if (!parsed) {
        return { valid: false, error: 'That server URL is not valid — check it for typos, spaces or a missing port.' };
    }
    // Refused before any request is built: fetch rejects a URL with credentials
    // in it, and its error message repeats the whole request URL, query
    // (?username=...&password=...) included, which the warning below then logged.
    if (parsed.hasCredentials) {
        return {
            valid: false,
            error: 'Remove the username and password from the server URL, and enter them in their own fields.'
        };
    }
    const base = parsed.url;
    // A URL with no scheme is read as http, so `base` alone cannot tell a typed
    // `http://` from no scheme at all, and the two deserve different orders.
    const typedScheme = parsed.schemeTyped;
    // Someone who typed https:// is never moved onto http. Someone who
    // typed http:// asked for it, so that is tried first and https is the upgrade.
    // With no scheme at all, https goes first: the old order put the password on
    // the wire in cleartext before anything had tried the panel's TLS port, and no
    // warning afterwards takes a sent password back.
    const askedForHttps = schemeOf(base) === 'https';
    const httpsBase = base.replace(/^http:/, 'https:');
    // A scheme the user did not type is a guess, and a guess must not cost the
    // whole deadline: an http-only panel behind a firewalled 443 would otherwise
    // make every scheme-less /configure wait CONFIGURE_TIMEOUT_MS before trying
    // what works. Only the attempt the user actually asked for gets the full one.
    // `guess` marks the attempt at a scheme the user did not type.
    const asked = { url: base, timeoutMs: CONFIGURE_TIMEOUT_MS, guess: false };
    const probe = { url: httpsBase, timeoutMs: CONFIGURE_PROBE_TIMEOUT_MS, guess: true };
    let attempts;
    if (askedForHttps) attempts = [asked];
    else if (typedScheme) attempts = [asked, probe];
    else attempts = [probe, asked];
    // Whether any attempt got an HTTP response at all: a server that answered is
    // reachable, and the error should say the URL is wrong, not the network.
    let anyAnswered = false;

    for (let i = 0; i < attempts.length; i++) {
        const { url, timeoutMs, guess } = attempts[i];
        const next = attempts[i + 1] || null;
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), timeoutMs);
        let answered = false;
        try {
            const apiUrl = buildXtremioApiUrl({ serverUrl: url, username, password });
            const res = await safeFetch(apiUrl, { signal: controller.signal });
            answered = true;

            // On a guessed scheme, a 404 is a miss, not a verdict: the host's https
            // port often runs a website with no /player_api.php while the panel is
            // on http. Only a 404, though. Some panels reject a wrong password with
            // 200 and [], {} or null, or a 401/403 page, and retrying those over
            // http would send the same password in cleartext. Decided from the
            // status, before the body: an HTML body fails to parse as JSON.
            if (res.status === 404 && guess && next) {
                discardBody(res);
                console.warn(
                    `[configure] ${new URL(url).origin} answered, but not as a panel; trying ${schemeOf(next.url)}`
                );
                continue;
            }
            // Counted only past the skip above: a guessed scheme's 404 says
            // nothing about whether the panel itself can be reached, and counting
            // it called a panel that was down "Not a valid Xtream server".
            anyAnswered = true;
            // Unauthenticated entry point against a user-supplied host: a small
            // cap here, since an auth response is tiny and anything large is abuse.
            const json = await readJsonCapped(res, 'credential check', 1024 * 1024);
            // `?.`: a panel answering a literal `null` threw here, and the catch
            // reported it as "Cannot reach that server", which it plainly could.
            if (!json?.user_info) {
                return { valid: false, error: guess && next ? HTTPS_PROBE_NOT_A_PANEL : 'Not a valid Xtream server' };
            }
            if (json.user_info.auth !== 1) return { valid: false, error: 'Invalid username or password' };
            if (json.user_info.status !== 'Active') return { valid: false, error: `Account is ${json.user_info.status || 'inactive'}` };

            const expDate = parseInt(json.user_info.exp_date, 10);
            if (expDate && expDate < Math.floor(Date.now() / 1000)) {
                return { valid: false, error: 'Account has expired' };
            }

            const si = json.server_info;
            let named = serverInfoOrigin(si);
            if (si && si.url && !named) {
                console.warn('[configure] provider server_info does not form a usable URL; keeping the one that connected');
            }
            // server_info cannot move the install URL to an unlisted host, which
            // decodeConfig would then refuse.
            if (named && !panelHostAllowed(named)) {
                console.warn(
                    `[configure] provider server_info names ${JSON.stringify(hostnameOf(named))}, ` +
                    'which is not in ALLOWED_PANEL_HOSTS; keeping the one that connected'
                );
                named = null;
            }
            // Nor onto http for someone who asked for https.
            if (named && askedForHttps && schemeOf(named) === 'http') {
                console.warn(
                    `[configure] provider server_info names http for ${JSON.stringify(hostnameOf(named))}; ` +
                    'keeping the https URL that connected'
                );
                named = null;
            }
            // And a surviving origin is adopted only once the credentials work
            // there. Checked last, so a refused host is never contacted, and
            // skipped for the origin that just answered.
            if (named && new URL(named).origin !== new URL(url).origin
                && !await credentialsWorkAt(named, username, password)) {
                console.warn(
                    `[configure] provider server_info names ${JSON.stringify(hostnameOf(named))}, ` +
                    'where these credentials did not work; keeping the one that connected'
                );
                named = null;
            }
            const finalUrl = named || url;
            // The only way onto http once https has worked: the provider's
            // server_info overriding it. A failed https attempt is never retried
            // over http, so there is no fallback downgrade to report.
            const downgrade = describeDowngrade(url, finalUrl, 'provider');
            if (downgrade) {
                console.warn(`[configure] ${new URL(finalUrl).host}: https→http downgrade (${downgrade.source}); credentials will travel in cleartext`);
            }

            return {
                valid: true,
                userInfo: json.user_info,
                resolvedUrl: finalUrl,
                downgrade
            };
        } catch (e) {
            // The caller gets no detail about why (that would make this page a port
            // scanner); the operator gets it in the log for every attempt.
            const reason = e.name === 'AbortError' ? 'timeout' : e.cause?.code || e.message;
            // Before any answer (refused, TLS failure, timeout) the next scheme is
            // tried. After one (a body that is not JSON, say), only an upgrade to
            // https may follow: moving on to http would send the password again,
            // in cleartext, past a server that has already answered.
            const tryNext = next && (!answered || schemeOf(next.url) === 'https');
            // Names the scheme actually coming next, which is no longer always https.
            console.warn(
                `[configure] connection to ${new URL(url).origin} ${answered ? 'answered, but not as a panel' : 'failed'}: ` +
                `${reason}${tryNext ? `; trying ${schemeOf(next.url)}` : ''}`
            );
            if (tryNext) continue;
            if (answered && guess && next) return { valid: false, error: HTTPS_PROBE_NOT_A_PANEL };
            if (anyAnswered) return { valid: false, error: 'Not a valid Xtream server' };
            return {
                valid: false,
                error: askedForHttps
                    ? 'Cannot reach that server over https — check the URL and port. If your provider only supports http, enter the address starting with http:// instead.'
                    : 'Cannot reach that server — check the URL and port.'
            };
        } finally {
            clearTimeout(timer);
        }
    }
}

module.exports = {
    CONFIGURE_TIMEOUT_MS,
    CONFIGURE_PROBE_TIMEOUT_MS,
    schemeOf,
    describeDowngrade,
    serverInfoOrigin,
    validateXtremioCredentials
};
