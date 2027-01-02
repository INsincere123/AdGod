const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');
// Rust integration feeds the actual injected JS; --standalone exercises the
// packaged library and starter rules directly without a Rust build.
function starterCode() {
    const { scriptlets } = require('../../node_modules/@adguard/scriptlets/dist/scriptlets.corelibs.json');
    const rules = fs.readFileSync(__dirname + '/../assets/starter_filters.txt', 'utf8');
    return rules.split(/\r?\n/).filter(line => line.startsWith('youtubekids.com,youtube-nocookie.com,youtube.com#%#//scriptlet(')).map(line => {
        const [name, ...args] = [...line.matchAll(/'([^']*)'/g)].map(m => m[1]);
        const { scriptlet } = scriptlets.find(entry => entry.names[0] === name);
        return `(function(...args) {
            const source = { name: ${JSON.stringify(name)}, args, verbose: false, domainName: location.hostname, engine: "corelibs", uniqueId: "adgod-" };
            (${scriptlet}).call(window, source, args);
        })(...${JSON.stringify(args)});`;
    }).join('\n');
}
const code = process.argv.includes('--standalone') ? starterCode() : fs.readFileSync(0, 'utf8');
const player = () => ({
    adPlacements: [1], playerAds: [2], adSlots: [3],
    streamingData: { formats: ['video'] }, videoDetails: { videoId: 'ok' },
});
const payload = JSON.stringify({ ...player(), playerResponse: player() });
const url = 'https://www.youtube.com/youtubei/v1/player?prettyPrint=false';
const context = Object.assign(vm.createContext(vm.constants.DONT_CONTEXTIFY), {
    location: new URL(url), console, URL, Request, Response, Headers, Proxy,
    document: { location: new URL(url), currentScript: null },
    fetch: async () => new Response(payload, { headers: { 'Content-Type': 'application/json' } }),
    XMLHttpRequest: class extends EventTarget {
        open(method, url) { this.responseType = ''; this.responseURL = url; this.readyState = 1; }
        send() {
            this.status = 200;
            this.statusText = 'OK';
            this.response = this.responseText = payload;
            this.readyState = 4;
            for (const name of ['readystatechange', 'load', 'loadend']) {
                this.dispatchEvent(new Event(name));
            }
        }
        abort() {}
        setRequestHeader() {}
        getResponseHeader() { return 'application/json'; }
        getAllResponseHeaders() { return 'content-type: application/json'; }
        overrideMimeType() {}
    },
    ProgressEvent: class extends Event {},
    setTimeout, clearTimeout, Event, EventTarget,
});
vm.runInContext('globalThis.window = globalThis; globalThis.Window = class Window {}; globalThis.self = window;', context);
vm.runInContext(code, context);
function check(p) {
    for (const key of ['adPlacements', 'playerAds', 'adSlots']) assert.equal(p[key], undefined, key);
    assert.equal(p.streamingData.formats[0], 'video');
    assert.equal(p.videoDetails.videoId, 'ok');
}
(async () => {
    vm.runInContext('var ytInitialPlayerResponse = ' + payload, context);
    check(context.ytInitialPlayerResponse);
    const result = await (await context.fetch(url)).json();
    check(result);
    check(result.playerResponse);
    const xhr = new context.XMLHttpRequest();
    xhr.open('GET', url);
    xhr.send();
    await new Promise(resolve => setTimeout(resolve, 30));
    check(JSON.parse(xhr.responseText));
    check(JSON.parse(xhr.responseText).playerResponse);
    const other = await (await context.fetch('https://www.youtube.com/youtubei/v1/browse')).json();
    assert.equal(other.adSlots[0], 3);
})().catch(error => { console.error(error); process.exitCode = 1; });
