// If https failed for any reason, validation used to retry over http and bake
// that http URL into the config token — so credentials travelled in cleartext
// forever because https hiccuped once during setup, with nothing said about it.
process.env.CONFIG_SECRET = 'test-secret-for-unit-tests';
process.env.ALLOW_PRIVATE_NETWORKS = 'true';

const {
    validateXtremioCredentials,
    describeDowngrade,
    schemeOf,
    renderConfigPage,
    CONFIGURE_TIMEOUT_MS,
    CONFIGURE_PROBE_TIMEOUT_MS
} = require('./support/internals.js');

const realFetch = global.fetch;

const OK_USER = { username: 'alice', auth: 1, status: 'Active' };

// Answers only for the schemes in `works`; anything else refuses the connection.
// `serverInfo` lets a provider name its own URL back, as real ones do.
function stubProvider({ works = ['https'], serverInfo = null } = {}) {
    const attempted = [];
    global.fetch = async (url) => {
        const scheme = new URL(url).protocol.replace(':', '');
        attempted.push(scheme);
        if (!works.includes(scheme)) {
            const err = new Error('connect refused');
            err.cause = { code: 'ECONNREFUSED' };
            throw err;
        }
        return {
            ok: true,
            status: 200,
            json: async () => ({ user_info: OK_USER, ...(serverInfo ? { server_info: serverInfo } : {}) })
        };
    };
    return attempted;
}

afterAll(() => { global.fetch = realFetch; });

// --- the pure helpers ------------------------------------------------------

test('schemeOf reads the scheme, defaulting to http', () => {
    expect(schemeOf('https://a.test')).toBe('https');
    expect(schemeOf('http://a.test')).toBe('http');
    expect(schemeOf('')).toBe('http');
    expect(schemeOf(undefined)).toBe('http');
});

test('describeDowngrade only fires on a real https to http drop', () => {
    expect(describeDowngrade('https://a.test', 'http://a.test', 'provider')).toStrictEqual({ from: 'https', to: 'http', source: 'provider' });
    expect(
        describeDowngrade('http://a.test', 'http://a.test', 'provider'),
        'http to http is not a downgrade'
    ).toBeNull();
    expect(
        describeDowngrade('https://a.test', 'https://a.test', 'provider'),
        'https preserved is not a downgrade'
    ).toBeNull();
    expect(
        describeDowngrade('http://a.test', 'https://a.test', 'provider'),
        'an upgrade is not a downgrade'
    ).toBeNull();
});

// --- the fallback route ----------------------------------------------------

test('an https request that falls back to http is reported', async () => {
    const attempted = stubProvider({ works: ['http'] });

    // Audit S7. This test used to be titled "an https request that falls back to
    // http is reported" and asserted that the retry happened: the password went out
    // over http, and the warning came afterwards. Anything that made the https
    // attempt fail — a reset on port 443 from someone on the path included — chose
    // cleartext on the user's behalf.
    const result = await validateXtremioCredentials('https://provider.test', 'u', 'p');

    expect(result.valid, 'https that fails is never retried over http').toBe(false);
    expect(attempted, 'no request went out over http').toStrictEqual(['https']);
    expect(result.error).toMatch(/over https/);
    expect(result.error, 'and the user is told how to choose http themselves').toMatch(/http:\/\//);
});

test('without a scheme, https is tried before the password can go out in cleartext', async () => {
    // Audit L9. This used to assert ['http', 'https']: the password went to the
    // panel's cleartext port first and reached TLS only after that failed, so a
    // panel supporting both never protected the one request that matters — and no
    // warning afterwards takes a sent password back.
    const attempted = stubProvider({ works: ['https'] });

    const result = await validateXtremioCredentials('provider.test', 'u', 'p');

    expect(attempted, 'nothing went out over http').toStrictEqual(['https']);
    expect(result.valid).toBe(true);
    expect(result.resolvedUrl).toMatch(/^https:/);
    expect(result.downgrade).toBeNull();
});

test('a scheme-less URL still reaches an http-only panel, just second', async () => {
    // The order is a preference, not a restriction. Most Xtream panels are http
    // only, and they have to keep working for a user who typed no scheme.
    const attempted = stubProvider({ works: ['http'] });

    const result = await validateXtremioCredentials('provider.test', 'u', 'p');

    expect(attempted, 'https first, then what works').toStrictEqual(['https', 'http']);
    expect(result.valid).toBe(true);
    expect(result.resolvedUrl, 'the panel that answered is the one baked into the token').toMatch(/^http:/);
    // Not a downgrade: they never asked for https, so there is nothing they lost.
    expect(result.downgrade).toBeNull();
});

// A host whose https port runs something else (a website, a reverse proxy) that
// answers /player_api.php with JSON, while the panel itself is on http. The
// guessed https attempt used to take that JSON as the final word and report
// "Not a valid Xtream server" without ever trying http.
function stubWebsiteOnHttps({ httpsBody = { message: 'Not Found' }, httpsStatus = 404, httpsHtml = false } = {}) {
    const attempted = [];
    global.fetch = async (url) => {
        const scheme = new URL(url).protocol.replace(':', '');
        attempted.push(scheme);
        if (scheme === 'https') {
            // An HTML page instead of JSON: reading it as JSON throws, as a
            // real body starting with "<!DOCTYPE html>" does.
            const json = httpsHtml
                ? async () => { throw new SyntaxError('Unexpected token \'<\', "<!DOCTYPE "... is not valid JSON'); }
                : async () => httpsBody;
            return { ok: httpsStatus < 300, status: httpsStatus, json };
        }
        return { ok: true, status: 200, json: async () => ({ user_info: OK_USER }) };
    };
    return attempted;
}

test('a scheme-less URL whose https port answers non-panel JSON still reaches the http panel', async () => {
    const attempted = stubWebsiteOnHttps();

    const result = await validateXtremioCredentials('provider.test', 'u', 'p');

    expect(attempted).toStrictEqual(['https', 'http']);
    expect(result.valid, result.error).toBe(true);
    expect(result.resolvedUrl).toMatch(/^http:/);
});

test('a real panel on the guessed https port that rejects the password is believed', async () => {
    // It answered as a panel, so its answer stands: retrying would send the
    // same password over http in cleartext for nothing.
    const attempted = stubWebsiteOnHttps({ httpsStatus: 200, httpsBody: { user_info: { auth: 0 } } });

    const result = await validateXtremioCredentials('provider.test', 'u', 'p');

    expect(attempted).toStrictEqual(['https']);
    expect(result).toStrictEqual({ valid: false, error: 'Invalid username or password' });
});

test('a guessed https panel that rejects the login with an empty body is believed, not retried over http', async () => {
    // Some panels (XUI) answer a wrong password with 200 and [], {} or null. That
    // is a panel's answer: retrying over http would send the same password in
    // cleartext. Only a 404 says /player_api.php does not exist on that port.
    for (const [httpsStatus, httpsBody] of [[200, []], [200, {}], [200, null], [401, {}], [403, { error: 'forbidden' }]]) {
        const attempted = stubWebsiteOnHttps({ httpsStatus, httpsBody });

        const result = await validateXtremioCredentials('provider.test', 'u', 'p');

        const label = `${httpsStatus} ${JSON.stringify(httpsBody)}`;
        expect(attempted, `${label}: nothing may go out over http`).toStrictEqual(['https']);
        expect(result.valid, label).toBe(false);
    }
});

test('a guessed https that answers with an HTML page other than 404 is believed, not retried over http', async () => {
    // The 404-only rule was checked after the body was read as JSON, so an HTML
    // body threw first, and the catch block moved on to http whenever another
    // attempt was left. A panel rejecting the login with an HTML 401/403 page
    // got the same password again in cleartext.
    for (const httpsStatus of [401, 403, 200, 500]) {
        const attempted = stubWebsiteOnHttps({ httpsStatus, httpsHtml: true });

        const result = await validateXtremioCredentials('provider.test', 'u', 'p');

        expect(attempted, `${httpsStatus} HTML: nothing may go out over http`).toStrictEqual(['https']);
        expect(result.valid, `${httpsStatus} HTML`).toBe(false);
    }
});

test('when the guessed https answers but not as a panel, the message says to type http:// if the panel uses it', async () => {
    // Nothing is retried over http, so the password is never re-sent in
    // cleartext without being asked; but "Not a valid Xtream server" left the
    // user with a panel that works over http and no idea why it was refused.
    for (const opts of [{ httpsStatus: 200, httpsHtml: true }, { httpsStatus: 403, httpsHtml: true }, { httpsStatus: 200, httpsBody: {} }, { httpsStatus: 200, httpsBody: [] }]) {
        const attempted = stubWebsiteOnHttps(opts);
        const result = await validateXtremioCredentials('provider.test', 'u', 'p');
        expect(attempted, JSON.stringify(opts)).toStrictEqual(['https']);
        expect(result.valid).toBe(false);
        expect(result.error, JSON.stringify(opts)).toMatch(/enter the address starting with http:\/\//);
        // Some real https panels answer a wrong password with `200 []`, so the
        // message must not point only at http: a user with a typo would switch
        // to http:// and send the same wrong password in cleartext.
        expect(result.error, JSON.stringify(opts)).toMatch(/username and password/);
    }
});

test('after the https 404 is skipped, an http panel that cannot be reached is reported as unreachable', async () => {
    // The skipped 404 counted as "a server answered", which chose the message,
    // so a panel that was down was called "Not a valid Xtream server".
    const attempted = [];
    global.fetch = async (url) => {
        const scheme = new URL(url).protocol.replace(':', '');
        attempted.push(scheme);
        if (scheme === 'https') return { ok: false, status: 404, json: async () => ({ message: 'Not Found' }) };
        throw Object.assign(new Error('connect refused'), { cause: { code: 'ECONNREFUSED' } });
    };

    const result = await validateXtremioCredentials('provider.test', 'u', 'p');

    expect(attempted).toStrictEqual(['https', 'http']);
    expect(result.valid).toBe(false);
    expect(result.error).toMatch(/Cannot reach that server/);
});

test('a guessed https that answers 404 with an HTML page still falls through to the http panel', async () => {
    // The common case: a website on 443 with no /player_api.php, the panel on 80.
    const attempted = stubWebsiteOnHttps({ httpsStatus: 404, httpsHtml: true });

    const result = await validateXtremioCredentials('provider.test', 'u', 'p');

    expect(attempted).toStrictEqual(['https', 'http']);
    expect(result.valid, result.error).toBe(true);
});

test('a server URL with a scheme other than http(s) is refused before any request', async () => {
    // normalizeUrl put http:// in front of anything without an http(s) scheme,
    // so "ftp://panel.test" became http://ftp://panel.test and the login check
    // went to a host called "ftp".
    for (const serverUrl of ['ftp://panel.test', 'javascript://panel.test', 'file://panel.test']) {
        const attempted = stubProvider({ works: ['http', 'https'] });
        const result = await validateXtremioCredentials(serverUrl, 'u', 'p');
        expect(attempted, `${serverUrl}: nothing contacted`).toStrictEqual([]);
        expect(result.valid).toBe(false);
        expect(result.error).toMatch(/server URL is not valid/);
    }
});

test('a typed https:// that answers non-panel JSON is not retried over http', async () => {
    const attempted = stubWebsiteOnHttps();

    const result = await validateXtremioCredentials('https://provider.test', 'u', 'p');

    expect(attempted).toStrictEqual(['https']);
    expect(result).toStrictEqual({ valid: false, error: 'Not a valid Xtream server' });
});

test('a typed http:// is still tried first, with https only as the upgrade', async () => {
    // The scheme-less reordering must not second-guess a scheme the user typed.
    const attempted = stubProvider({ works: ['http', 'https'] });

    const result = await validateXtremioCredentials('http://provider.test', 'u', 'p');

    expect(result.valid).toBe(true);
    expect(attempted, 'what the user asked for is what is used').toStrictEqual(['http']);
});

// Audit F1. The two halves of the case fix, asserted where the scheme order is
// decided rather than in the helper: a capitalized scheme has to reach the panel
// it names, and a capitalized `HTTPS://` has to keep the S7 protection that a
// lowercase one gets. A case-insensitive test in normalizeUrl alone would pass
// the first of these and fail the second.
test('a typed Http:// reaches the panel over http, not a host called http', async () => {
    const attempted = stubProvider({ works: ['http', 'https'] });

    const result = await validateXtremioCredentials('Http://provider.test', 'u', 'p');

    expect(result.valid).toBe(true);
    expect(attempted, 'the typed scheme is honoured, not re-prefixed').toStrictEqual(['http']);
    expect(result.resolvedUrl).toBe('http://provider.test');
});

test('a typed HTTPS:// is never tried over http', async () => {
    const attempted = stubProvider({ works: ['http'] });

    const result = await validateXtremioCredentials('HTTPS://provider.test', 'u', 'p');

    expect(result.valid, 'https that fails is never retried over http').toBe(false);
    expect(attempted, 'the password never went out in cleartext').toStrictEqual(['https']);
});

test('the guessed scheme is bounded by the shorter deadline, not the full one', async () => {
    // Trying https first costs nothing when it fails fast, but an http-only panel
    // behind a firewalled 443 hangs instead — and that wait is paid by every
    // scheme-less /configure. The attempt the user did not ask for gets the probe
    // deadline; the one they did gets the full one.
    expect(
        CONFIGURE_PROBE_TIMEOUT_MS,
        'a guess must not cost as much as a request the user actually made'
    ).toBeLessThan(CONFIGURE_TIMEOUT_MS);

    const deadlines = [];
    const realSetTimeout = global.setTimeout;
    global.setTimeout = (fn, ms, ...rest) => {
        deadlines.push(ms);
        return realSetTimeout(fn, ms, ...rest);
    };
    try {
        stubProvider({ works: ['http'] });
        await validateXtremioCredentials('provider.test', 'u', 'p');
    } finally {
        global.setTimeout = realSetTimeout;
    }

    // One timer per attempt, in attempt order: the https guess, then http.
    const attemptDeadlines = deadlines.filter(
        ms => ms === CONFIGURE_PROBE_TIMEOUT_MS || ms === CONFIGURE_TIMEOUT_MS
    );
    expect(attemptDeadlines).toStrictEqual([CONFIGURE_PROBE_TIMEOUT_MS, CONFIGURE_TIMEOUT_MS]);
});

test('https that works is never reported as downgraded', async () => {
    stubProvider({ works: ['https'] });

    const result = await validateXtremioCredentials('https://provider.test', 'u', 'p');

    expect(result.valid).toBe(true);
    expect(result.downgrade, 'nothing to warn about').toBeNull();
});

test('a user who asked for http is not warned about getting http', async () => {
    stubProvider({ works: ['http'] });

    const result = await validateXtremioCredentials('http://provider.test', 'u', 'p');

    expect(result.valid).toBe(true);
    expect(result.downgrade, 'they never asked for https').toBeNull();
});

// --- the provider-controlled route -----------------------------------------

test('a provider cannot move someone who asked for https onto http', async () => {
    // Audit S7. This used to assert that the provider's http was adopted and reported.
    // Adopting it baked cleartext into the install URL on the strength of the panel's
    // own configuration, for a user who had typed https.
    stubProvider({
        works: ['https'],
        serverInfo: { url: 'provider.test', server_protocol: 'http', port: '8080' }
    });

    const result = await validateXtremioCredentials('https://provider.test', 'u', 'p');

    expect(result.valid).toBe(true);
    expect(result.downgrade).toBeNull();
    expect(result.resolvedUrl, 'the https URL that connected is kept').toMatch(/^https:\/\/provider\.test/);
});

test('a provider downgrade is still reported where the user never asked for https', async () => {
    // Typed without a scheme: http failed, https worked, and the panel names http on
    // another port. The user did not ask for https, so the panel is followed — and the
    // banner says so. The named origin has to answer: since audit S8, one is adopted
    // only once the credentials work there too.
    const serverInfo = { url: 'provider.test', server_protocol: 'http', port: '8080' };
    global.fetch = async (url) => {
        if (new URL(url).origin === 'http://provider.test') {
            throw Object.assign(new Error('connect refused'), { cause: { code: 'ECONNREFUSED' } });
        }
        return { ok: true, status: 200, json: async () => ({ user_info: OK_USER, server_info: serverInfo }) };
    };

    const result = await validateXtremioCredentials('provider.test', 'u', 'p');

    expect(result.downgrade, 'attributed to the provider').toStrictEqual({ from: 'https', to: 'http', source: 'provider' });
    expect(result.resolvedUrl).toMatch(/^http:\/\/provider\.test:8080/);
});

test('a provider that keeps https is not reported', async () => {
    stubProvider({
        works: ['https'],
        serverInfo: { url: 'provider.test', server_protocol: 'https', https_port: '443' }
    });

    const result = await validateXtremioCredentials('https://provider.test', 'u', 'p');
    expect(result.downgrade).toBeNull();
});

// --- what the user actually sees -------------------------------------------

test('the configure page warns when the connection was downgraded', () => {
    const html = renderConfigPage({
        serverUrl: 'http://provider.test',
        username: 'alice',
        password: 'secret',
        status: { valid: true, userInfo: OK_USER, downgrade: { from: 'https', to: 'http', source: 'provider' } }
    });

    // Match the banner markup, not the class name — the stylesheet mentions
    // `status-warning` on every render whether or not a banner is shown.
    expect(html, 'a warning banner is rendered').toMatch(/status-banner status-warning/);
    expect(html).toMatch(/Connected over http, not https/);
    expect(html, 'the actual consequence is spelled out').toMatch(/cleartext/);
    expect(html, 'and the cause is named').toMatch(/provider asked for http/);
});

test('a clean connection renders no warning at all', () => {
    const html = renderConfigPage({
        serverUrl: 'https://provider.test',
        username: 'alice',
        password: 'secret',
        status: { valid: true, userInfo: OK_USER, downgrade: null }
    });

    expect(html, 'no warning banner').not.toMatch(/status-banner status-warning/);
    expect(html, 'and no scare text anywhere').not.toMatch(/cleartext/);
    expect(html, 'just the success banner').toMatch(/status-banner status-success/);
});
