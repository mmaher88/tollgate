// Loads the pages of core/crates/mitm/tests/browser.rs in Chromium through the proxy and
// checks what a browser alone can show. The fixture page, once without a
// Content-Security-Policy and once with each of the fixture's: which elements end up
// hidden, that the page's own script still runs, and that the policy refused nothing. The
// scriptlets page: that each scriptlet did its work, as the page's own scripts record it.
// The videos page, through the proxy that is set to keep videos from starting: which
// videos play and which do not, before and after the visitor asks.
// Run by browser-check.sh.
//
//   node browser-check.js <proxy address> <page URL> <scriptlets URL> \
//       <proxy address for videos> <videos URL>
const { chromium } = require('playwright');

const [proxy, page, scriptlets, videosProxy, videos] = process.argv.slice(2);
// The ids of the fixture's elements, and whether each is hidden in the end (null: removed
// from the page).
const EXPECTED = {
  site: true,
  attribute: true,
  generic: true,
  'ad-banner': true,
  late: true,
  toggled: true,
  kept: false,
  excepted: false,
  // By procedural rules.
  'has-text': true,
  'has-text-kept': false,
  'late-text': true,
  upward: true,
  styled: false,
  removed: null,
  unlocked: false,
  'by-attr': true,
  'by-css': true,
  'by-length': true,
  short: false,
  'by-xpath': true,
  promoted: false,
  'on-path': true,
  'off-path': false,
};
// Where a policy comes from: a header, which the proxy widens, or a <meta> element in the
// page, which it cannot, so the script's requests may be refused there.
const CASES = [
  { name: 'no policy', query: '' },
  ...['strict', 'inline', 'hosts', 'none', 'self'].map((policy) => ({
    name: `header: ${policy}`,
    query: `?csp=${policy}`,
  })),
  { name: 'meta: self', query: '?meta=self' },
  { name: 'meta: strict', query: '?meta=strict', metaRefuses: true },
];

(async () => {
  // The proxy's certificates are from a CA made for the run. Chromium is told to accept
  // them from the start: Playwright's ignoreHTTPSErrors has it refuse a certificate first
  // and connect again, and a refused certificate teaches the proxy to pass the host through.
  const browser = await chromium.launch({
    proxy: { server: `http://${proxy}` },
    args: ['--ignore-certificate-errors'],
  });
  let failed = false;
  for (const test of CASES) {
    const context = await browser.newContext();
    const tab = await context.newPage();
    const refused = [];
    await tab.exposeFunction('refusedByPolicy', (what) => refused.push(what));
    await tab.addInitScript(() => {
      document.addEventListener('securitypolicyviolation', (event) => {
        window.refusedByPolicy(`${event.effectiveDirective} ${event.blockedURI}`);
      });
    });
    await tab.goto(page + test.query);
    await tab.waitForTimeout(1200);
    const seen = await tab.evaluate((ids) => {
      const hidden = {};
      for (const id of ids) {
        const element = document.getElementById(id);
        hidden[id] = element ? getComputedStyle(element).display === 'none' : null;
      }
      // What the rules with an action leave behind.
      const unlocked = document.getElementById('unlocked');
      const changed = {
        'the style of a rule is applied': getComputedStyle(document.getElementById('styled')).height === '77px',
        'the style of a procedural rule is applied':
          getComputedStyle(document.getElementById('promoted-body')).color === 'rgb(1, 2, 3)',
        'a class is removed': !unlocked.classList.contains('locked'),
        'an attribute is removed': !unlocked.hasAttribute('data-locked'),
      };
      return { hidden, changed, ran: window.fixtureRan === true };
    }, Object.keys(EXPECTED));
    const problems = [];
    if (!seen.ran) problems.push("the page's own script did not run");
    for (const [what, done] of Object.entries(seen.changed)) {
      if (!done) problems.push(`not so: ${what}`);
    }
    for (const [id, hidden] of Object.entries(EXPECTED)) {
      // With a policy in the page itself only the stylesheet is sure to get through: the
      // rules by class and id, which the script asks for, may not.
      const byScript = ['generic', 'ad-banner', 'late', 'toggled'].includes(id);
      if (test.metaRefuses && byScript) continue;
      if (seen.hidden[id] !== hidden) {
        const state = seen.hidden[id] === null ? 'not there' : seen.hidden[id] ? 'hidden' : 'shown';
        problems.push(`#${id} is ${state}`);
      }
    }
    const ours = refused.filter((what) => what.includes('/.tollgate/'));
    if (ours.length && !test.metaRefuses) problems.push(`refused: ${ours.join(', ')}`);
    console.log(`${problems.length ? 'FAIL' : 'ok  '} ${test.name}`);
    for (const problem of problems) console.log(`       ${problem}`);
    if (refused.length) console.log(`       (policy refused: ${refused.join(', ')})`);
    failed ||= problems.length > 0;
    await context.close();
  }

  const context = await browser.newContext();
  const tab = await context.newPage();
  const errors = [];
  tab.on('pageerror', (error) => errors.push(error.message));
  await tab.goto(scriptlets);
  await tab.waitForFunction(() => window.done === true, null, { timeout: 15000 }).catch(() => {});
  const results = (await tab.evaluate(() => window.results)) || {};
  if (!Object.keys(results).length) {
    console.log('FAIL scriptlets: the page recorded nothing');
    failed = true;
  }
  for (const [name, result] of Object.entries(results)) {
    console.log(`${result === true ? 'ok  ' : 'FAIL'} scriptlet: ${name}${result === true ? '' : ` (${result})`}`);
    failed ||= result !== true;
  }
  // A stopped script is the scriptlets' doing; anything else the page threw is not.
  const unexpected = errors.filter((message) => !message.includes('tollgate-'));
  if (unexpected.length) {
    console.log(`FAIL scriptlets: the page threw ${unexpected.join('; ')}`);
    failed = true;
  }
  await context.close();
  await browser.close();

  failed = (await checkVideos()) || failed;
  process.exit(failed ? 1 : 0);
})();

// The videos page, once through the first proxy, where every video starts as the page
// says, and once through the one that keeps videos from starting. Chromium is told to let
// any video start, so that what stops one is the proxy's script and not the browser, and
// to say what tracks a video has, as Safari does. Returns true when something is not as
// it should be.
async function checkVideos() {
  let failed = false;
  const expect = (name, got, want) => {
    const ok = JSON.stringify(got) === JSON.stringify(want);
    const wanted = ok ? '' : ` (not ${JSON.stringify(want)})`;
    console.log(`${ok ? 'ok  ' : 'FAIL'} videos: ${name}: ${JSON.stringify(got)}${wanted}`);
    failed ||= !ok;
  };
  const state = (frame, id) =>
    frame.evaluate((id) => (document.getElementById(id).paused ? 'paused' : 'playing'), id);
  const result = (tab, id) => tab.evaluate((id) => window.results[id], id);

  for (const kept of [false, true]) {
    console.log(kept ? '     with videos kept from starting' : '     as the pages are');
    const browser = await chromium.launch({
      proxy: { server: `http://${kept ? videosProxy : proxy}` },
      args: [
        '--ignore-certificate-errors',
        '--autoplay-policy=no-user-gesture-required',
        '--enable-blink-features=AudioVideoTracks',
      ],
    });
    const context = await browser.newContext({ hasTouch: true, viewport: { width: 400, height: 700 } });
    const tab = await context.newPage();
    const errors = [];
    tab.on('pageerror', (error) => errors.push(error.message));
    // The page's clock is the test's, so that "ten seconds later" takes none.
    await tab.clock.install();
    await tab.goto(videos);
    const settle = async (ms) => {
      await tab.clock.runFor(ms);
      await tab.waitForTimeout(700);
    };
    await settle(500);
    const early = tab.frames().find((frame) => frame.url().includes('?early'));

    expect('a video with the autoplay attribute', await state(tab, 'auto'), kept ? 'paused' : 'playing');
    expect('a silent clip that loops', await state(tab, 'loop-silent'), 'playing');
    expect('a muted loop with a sound track', await state(tab, 'loop-sound'), kept ? 'paused' : 'playing');
    expect('play() from the page', await result(tab, 'script'), kept ? 'NotAllowedError' : 'played');
    expect("a frame's video with the autoplay attribute", await state(early, 'v'), kept ? 'paused' : 'playing');

    if (kept) {
      // Moving a finger over the page to scroll is not asking.
      const session = await context.newCDPSession(tab);
      const at = (y) => [{ x: 200, y, id: 1 }];
      await session.send('Input.dispatchTouchEvent', { type: 'touchStart', touchPoints: at(600) });
      for (const y of [560, 500, 420, 340]) {
        await session.send('Input.dispatchTouchEvent', { type: 'touchMove', touchPoints: at(y) });
      }
      await session.send('Input.dispatchTouchEvent', { type: 'touchEnd', touchPoints: [] });
      await tab.evaluate(() => window.attemptLater('later', 0));
      await settle(200);
      expect('play() after a scroll', await result(tab, 'later'), 'NotAllowedError');
      // Nor is a click the page makes up.
      await tab.evaluate(() => {
        document.body.click();
        window.attemptLater('later', 0);
      });
      await settle(200);
      expect('play() after a click the page made up', await result(tab, 'later'), 'NotAllowedError');
      await tab.evaluate(() => window.scrollTo(0, 0));

      // A tap is, also for a player that plays two seconds later, having fetched.
      await tab.touchscreen.tap(300, 400);
      await tab.evaluate(() => window.attemptLater('later', 2000));
      await settle(2300);
      expect('play() two seconds after a tap', await result(tab, 'later'), 'played');
      expect('and that video', await state(tab, 'later'), 'playing');

      // Long after the tap another video does not start, and the one that was started
      // may be started again by the page.
      await tab.clock.runFor(10000);
      await tab.evaluate(() => window.attempt('script'));
      await settle(200);
      expect('play() of another video ten seconds later', await result(tab, 'script'), 'NotAllowedError');
      await tab.evaluate(() => {
        document.getElementById('later').pause();
        window.attempt('later');
      });
      await settle(200);
      expect('play() again of the video the visitor started', await result(tab, 'later'), 'played');
    }

    await tab.click('#go');
    await settle(200);
    expect('play() in a click', await result(tab, 'tapped'), 'played');

    // A click on the page: the frame that was there is asked to play, and a frame with a
    // video that starts by itself is brought in.
    await tab.clock.runFor(10000);
    await tab.click('#frame-go');
    await settle(500);
    await tab.waitForTimeout(800);
    expect('a frame asked to play after a click on the page', await early.evaluate(() => window.result), 'played');
    const late = tab.frames().find((frame) => frame.url().includes('?late'));
    expect('a frame brought in by a click, with the autoplay attribute', late ? await state(late, 'v') : 'no frame', 'playing');
    if (kept) {
      // The frames tell each other of the click; the pages' own listeners hear none of it.
      expect("what the page's listeners heard of that", await tab.evaluate(() => window.seen), []);
      expect("and the frame's", await early.evaluate(() => window.seen), ['"play"']);
    }
    expect('errors the pages threw', errors, []);
    await context.close();
    await browser.close();
  }
  return failed;
}
