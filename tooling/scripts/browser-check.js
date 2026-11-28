// Loads the fixture of core/crates/mitm/tests/browser.rs in Chromium through the proxy,
// once without a Content-Security-Policy and once with each of the fixture's, and checks
// what a browser alone can show: which elements end up hidden, that the page's own script
// still runs, and that the policy refused nothing. Run by browser-check.sh.
//
//   node browser-check.js <proxy address> <page URL>
const { chromium } = require('playwright');

const [proxy, page] = process.argv.slice(2);
// The ids of the fixture's elements, and whether each is hidden in the end.
const EXPECTED = {
  site: true,
  attribute: true,
  generic: true,
  'ad-banner': true,
  late: true,
  toggled: true,
  kept: false,
  excepted: false,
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
      return { hidden, ran: window.fixtureRan === true };
    }, Object.keys(EXPECTED));
    const problems = [];
    if (!seen.ran) problems.push("the page's own script did not run");
    for (const [id, hidden] of Object.entries(EXPECTED)) {
      // With a policy in the page itself only the stylesheet is sure to get through: the
      // rules by class and id, which the script asks for, may not.
      const byScript = ['generic', 'ad-banner', 'late', 'toggled'].includes(id);
      if (test.metaRefuses && byScript) continue;
      if (seen.hidden[id] !== hidden) {
        problems.push(`#${id} is ${seen.hidden[id] ? 'hidden' : 'shown'}`);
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
  await browser.close();
  process.exit(failed ? 1 : 0);
})();
