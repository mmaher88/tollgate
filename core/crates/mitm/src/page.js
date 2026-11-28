// Tollgate's part in a page: hiding what the generic cosmetic rules of the filter lists
// name. Most of those rules are keyed by one class or id, and a list has tens of thousands,
// so the page is given only the rules for the classes and ids it uses: this script collects
// them as the page grows and asks the proxy, on the device, which rules they bring. The
// rules for the page's site come with the stylesheet next to this script.
(() => {
  'use strict';
  const endpoint = new URL('/.tollgate/1/selectors', location.href).href;
  // Longer names than this are generated ones, which no list has a rule for.
  const LONGEST = 128;
  // Per request, and in all: a page that keeps making up new names is left alone.
  const BATCH = 2000;
  const MOST = 40000;
  const WAIT_MS = 40;
  const RETRY_MS = 1500;

  const seen = { c: new Set(), i: new Set() };
  const fresh = { c: [], i: [] };
  let sheet = null;
  let timer = 0;
  let busy = false;
  let stopped = false;
  let failures = 0;

  const note = (kind, name) => {
    if (!name || name.length > LONGEST || seen[kind].has(name)) return;
    seen[kind].add(name);
    fresh[kind].push(name);
  };

  // getAttribute, since a form's `id` property can be one of its fields, and an SVG
  // element's `className` is not a string.
  const read = (element) => {
    note('i', element.getAttribute('id'));
    const classes = element.getAttribute('class');
    if (classes) for (const name of classes.split(/\s+/)) note('c', name);
  };

  const survey = (node) => {
    if (node.nodeType !== 1) return;
    read(node);
    for (const element of node.querySelectorAll('[id],[class]')) read(element);
  };

  const hide = (selectors) => {
    if (!selectors.length) return;
    if (!sheet) sheet = new CSSStyleSheet();
    for (const selector of selectors) {
      // One rule each: a selector this browser does not know costs only itself.
      try {
        sheet.insertRule(selector + '{display:none!important}', sheet.cssRules.length);
      } catch (e) {}
    }
    // Again each time, in case the page replaced the list instead of adding to it.
    if (!document.adoptedStyleSheets.includes(sheet)) {
      document.adoptedStyleSheets = [...document.adoptedStyleSheets, sheet];
    }
  };

  const stop = () => {
    stopped = true;
    observer.disconnect();
    clearTimeout(timer);
    fresh.c.length = fresh.i.length = 0;
  };

  const schedule = (wait) => {
    if (stopped || busy || timer || !(fresh.c.length || fresh.i.length)) return;
    timer = setTimeout(ask, wait);
  };

  const ask = async () => {
    timer = 0;
    if (stopped || busy) return;
    const c = fresh.c.splice(0, BATCH);
    const i = fresh.i.splice(0, BATCH);
    busy = true;
    let wait = WAIT_MS;
    try {
      // text/plain keeps the request a simple one where the frame has no origin of its own.
      const response = await fetch(endpoint, {
        method: 'POST',
        headers: { 'content-type': 'text/plain' },
        body: JSON.stringify({ u: location.href, c, i }),
        cache: 'no-store',
      });
      const answer = response.ok ? await response.json() : null;
      if (!answer || answer.tollgate !== 1 || !Array.isArray(answer.hide)) {
        // Not Tollgate's answer: this site is no longer filtered. Ask nothing more.
        stop();
      } else {
        failures = 0;
        hide(answer.hide);
        if (!answer.more || seen.c.size + seen.i.size > MOST) stop();
      }
    } catch (e) {
      // The request did not get through, as when the network changes: once more, later.
      failures += 1;
      if (failures > 2) {
        stop();
      } else {
        fresh.c.unshift(...c);
        fresh.i.unshift(...i);
        wait = RETRY_MS;
      }
    }
    busy = false;
    schedule(wait);
  };

  const observer = new MutationObserver((records) => {
    for (const record of records) {
      if (record.type === 'attributes') read(record.target);
      else for (const node of record.addedNodes) survey(node);
    }
    schedule(WAIT_MS);
  });
  observer.observe(document, {
    subtree: true,
    childList: true,
    attributes: true,
    attributeFilter: ['class', 'id'],
  });
  if (document.documentElement) survey(document.documentElement);
  schedule(0);
})();
