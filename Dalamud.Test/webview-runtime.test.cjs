// Run with node --test Dalamud.Test/webview-runtime.test.cjs
const test = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');
const path = require('node:path');
const script = fs.readFileSync(path.join(__dirname,
  '../Dalamud/Interface/WebView/Internal/Resources/webview-runtime.js'), 'utf8');
const ok = seq => ({ ok: true, headers: { get: () => seq }, arrayBuffer: async () => new ArrayBuffer(1) });

function runtime(fetch) {
  let inbound;
  const jobs = new Map();
  let id = 0;
  const enqueue = (fn, delay = 0) => { jobs.set(++id, { fn, delay }); return id; };
  const cancel = key => jobs.delete(key);
  const window = { addEventListener() {}, chrome: { webview: {
    addEventListener(_, cb) { inbound = cb; }
  } } };
  vm.runInNewContext(script, {
    window, document: { readyState: 'loading', addEventListener() {} }, fetch, AbortController,
    requestAnimationFrame: enqueue, cancelAnimationFrame: cancel, setTimeout: enqueue, clearTimeout: cancel
  });
  const seen = [];
  const subscribe = () => window.dalamud.stream.subscribe('a', x => seen.push(x.seq));
  const off = subscribe();
  return {
    seen, off, subscribe, jobs,
    state: window.dalamud.state,
    hydrate(states, streams) { inbound({ data: { __dalamud: 'hydrate', states, streams } }); },
    tick(seq, url = '/a') { inbound({ data: { __dalamud: 'streamTick', channel: 'a', url, seq } }); },
    async step() {
      const list = [...jobs.values()];
      jobs.clear();
      list.forEach(x => x.fn());
      await new Promise(resolve => setImmediate(resolve));
      return list.map(x => x.delay);
    }
  };
}

for (const failure of ['404', 'reject', 'stale']) {
  test(failure + ' backs off and stops until the next version', async () => {
    let count = 0;
    const r = runtime(async () => {
      if (++count > 4) return ok(3);
      if (failure === 'reject') throw new Error('offline');
      return failure === '404' ? { ok: false } : ok(1);
    });
    const delays = [];
    for (let i = 0; i < 120; i++) {
      r.tick(2);
      delays.push(...await r.step());
    }
    assert.equal(count, 4);
    assert.deepEqual(delays.filter(Boolean), [100, 200, 400]);
    assert.equal(r.jobs.size, 0);
    r.tick(3);
    await r.step();
    assert.deepEqual(r.seen, [3]);
  });
}

test('transient failure, final unsubscribe, resubscribe and shared-memory resize', async () => {
  let n = 0;
  const r = runtime(async url => ++n < 3 ? { ok: false } : ok(url.startsWith('/b') ? 10 : 9));
  r.tick(9);
  await r.step();
  r.off();
  assert.equal(r.jobs.size, 0);
  r.subscribe();
  for (let i = 0; i < 4; i++) await r.step();
  assert.equal(n, 3);
  r.tick(8);
  await r.step();
  r.tick(10, '/b');
  r.tick(9, '/a');
  await r.step();
  assert.deepEqual(r.seen, [9, 10]);
  assert.equal(r.jobs.size, 0);
});

test('coalesces in-flight updates and ignores late completions after cancellation', async () => {
  const calls = [];
  const r = runtime((url, { signal }) => new Promise(resolve => calls.push({ resolve, signal, url })));
  r.tick(1);
  await r.step();
  r.tick(2);
  r.tick(3);
  await r.step();
  calls[0].resolve(ok(1));
  await r.step();
  await r.step();
  assert.equal(calls[1].url, '/a?seq=3');
  r.tick(4, '/new');
  await r.step();
  assert.ok(calls[1].signal.aborted);
  calls[1].resolve(ok(5));
  calls[2].resolve(ok(4));
  await r.step();
  r.tick(5, '/new');
  await r.step();
  r.off();
  assert.ok(calls[3].signal.aborted);
  calls[3].resolve(ok(6));
  await r.step();
  assert.deepEqual(r.seen, [1, 4]);
  assert.equal(r.jobs.size, 0);
});

test('a recreated page hydrates JSON and fetches the current stream on late subscription', async () => {
  for (let i = 0; i < 2; i++) {
    const calls = [];
    const r = runtime(async url => { calls.push(url); return ok(17); });
    r.off();
    r.hydrate({ title: 'saved' }, { a: { url: '/current', seq: 17 } });
    assert.equal(r.state.get('title'), 'saved');
    await r.step();
    assert.deepEqual(calls, []);
    const unsubscribe = r.subscribe();
    await r.step();
    assert.deepEqual(calls, ['/current?seq=17']);
    assert.deepEqual(r.seen, [17]);
    unsubscribe();
    assert.equal(r.jobs.size, 0);
  }
});
