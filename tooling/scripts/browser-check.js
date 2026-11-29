// Loads the pages of core/crates/mitm/tests/browser.rs in Chromium through the proxy and
// checks what a browser alone can show. The fixture page, once without a
// Content-Security-Policy and once with each of the fixture's: which elements end up
// hidden, that the page's own script still runs, and that the policy refused nothing. The
// scriptlets page: that each scriptlet did its work, as the page's own scripts record it.
// Run by browser-check.sh.
//
//   node browser-check.js <proxy address> <page URL> <scriptlets URL>
const { chromium } = require('playwright');

const [proxy, page, scriptlets] = process.argv.slice(2);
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
  process.exit(failed ? 1 : 0);
})();
