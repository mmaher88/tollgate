function tollgateTrustedClickElement(selectors, conditions, delay) {
  // trusted-click-element(selectors[, conditions[, delay]]): clicks elements as they
  // appear, one after the other in the order given, as a visitor would to answer a
  // notice. A selector may reach into shadow trees with " >>> ". conditions are
  // "cookie:name=value" or "localStorage:name=value", with a leading ! for "unless";
  // delay is in milliseconds. Gives up ten seconds after it starts.
  const split = (list) => {
    // At commas, but not at those inside brackets or quotes.
    const parts = [];
    let depth = 0;
    let quote = '';
    let part = '';
    for (const ch of String(list || '')) {
      if (quote) {
        if (ch === quote) quote = '';
      } else if (ch === '"' || ch === "'") {
        quote = ch;
      } else if (ch === '(' || ch === '[') {
        depth += 1;
      } else if (ch === ')' || ch === ']') {
        depth -= 1;
      } else if (ch === ',' && depth === 0) {
        parts.push(part.trim());
        part = '';
        continue;
      }
      part += ch;
    }
    parts.push(part.trim());
    return parts.filter(Boolean);
  };
  const steps = split(selectors);
  if (!steps.length) return;

  const same = (pattern, value) => {
    if (pattern === undefined || pattern === '') return true;
    return /^\/.+\/[a-z]*$/.test(pattern) ? tollgatePattern(pattern).test(value) : pattern === value;
  };
  for (let condition of split(conditions)) {
    const unless = condition.charAt(0) === '!';
    if (unless) condition = condition.slice(1);
    const colon = condition.indexOf(':');
    if (colon === -1) continue;
    const kind = condition.slice(0, colon);
    const rest = condition.slice(colon + 1);
    const equals = rest.indexOf('=');
    const name = (equals === -1 ? rest : rest.slice(0, equals)).trim();
    const value = equals === -1 ? undefined : rest.slice(equals + 1).trim();
    let pairs = [];
    try {
      if (kind === 'cookie') {
        pairs = document.cookie.split(';').map((pair) => {
          const at = pair.indexOf('=');
          return at === -1 ? [pair.trim(), ''] : [pair.slice(0, at).trim(), pair.slice(at + 1).trim()];
        });
      } else if (kind === 'localStorage') {
        pairs = Object.keys(window.localStorage).map((key) => [key, window.localStorage.getItem(key)]);
      } else {
        continue;
      }
    } catch (e) {}
    const met = pairs.some((pair) => same(name, pair[0]) && same(value, pair[1]));
    if (met === unless) return;
  }

  const find = (selector) => {
    let root = document;
    let element = null;
    for (const part of selector.split(/\s*>>>\s*/)) {
      if (!root) return null;
      try {
        element = root.querySelector(part);
      } catch (e) {
        return null;
      }
      if (!element) return null;
      root = element.shadowRoot;
    }
    return element;
  };

  let next = 0;
  let timer = 0;
  let observer = null;
  let deadline = 0;
  const stop = () => {
    if (observer) observer.disconnect();
    clearTimeout(timer);
    next = steps.length;
  };
  const attempt = () => {
    timer = 0;
    if (next >= steps.length) return;
    if (Date.now() > deadline) return stop();
    const element = find(steps[next]);
    if (element) {
      next += 1;
      element.click();
      if (next >= steps.length) return stop();
    }
    // Again when the page changes, and at least every half second.
    timer = setTimeout(attempt, element ? 50 : 500);
  };
  const start = () => {
    deadline = Date.now() + 10000;
    observer = new MutationObserver(() => {
      if (timer) clearTimeout(timer);
      timer = setTimeout(attempt, 20);
    });
    observer.observe(document, { childList: true, subtree: true, attributes: true });
    attempt();
  };
  const wait = Number(delay);
  if (wait > 0) setTimeout(start, wait);
  else start();
}
