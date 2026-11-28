// Tollgate's part in a page, for what a stylesheet alone cannot do.
//
// Generic rules: most of the lists' generic cosmetic rules are keyed by one class or id,
// and a list has tens of thousands, so the page is given only the rules for the classes
// and ids it uses. This script collects them as the page grows and asks the proxy, on the
// device, which rules they bring. The rules for the page's site come with the stylesheet
// next to this script.
//
// Procedural rules: the rules for the page's site that pick elements by more than a
// selector (their text, their computed style, an ancestor), or that do more than hide
// (remove an element, an attribute or a class, or style an element picked that way). The
// proxy puts them in place of the empty list below, and they are applied again whenever
// the page changes.
((procedural) => {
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

  // Adds CSS rules to a stylesheet of the script's own, one at a time: a rule this browser
  // does not know costs only itself.
  const style = (rules) => {
    if (!rules.length) return;
    if (!sheet) sheet = new CSSStyleSheet();
    for (const rule of rules) {
      try {
        sheet.insertRule(rule, sheet.cssRules.length);
      } catch (e) {}
    }
    // Again each time, in case the page replaced the list instead of adding to it.
    if (!document.adoptedStyleSheets.includes(sheet)) {
      document.adoptedStyleSheets = [...document.adoptedStyleSheets, sheet];
    }
  };

  // ---- Procedural rules ----

  // What a rule's argument matches: /.../ is a regular expression, anything else is
  // looked for as written, or with `whole`, has to be the whole value.
  const matcher = (text, whole) => {
    const delimited = /^\/(.+)\/([a-z]*)$/.exec(text);
    if (delimited) {
      try {
        const expression = new RegExp(delimited[1], delimited[2].replace(/[gy]/g, ''));
        return (value) => expression.test(value);
      } catch (e) {
        return () => false;
      }
    }
    return whole ? (value) => value === text : (value) => value.includes(text);
  };
  const unquoted = (text) => {
    const trimmed = text.trim();
    const quote = trimmed.charAt(0);
    const quoted = (quote === '"' || quote === "'") && trimmed.length > 1 && trimmed.endsWith(quote);
    return quoted ? trimmed.slice(1, -1) : trimmed;
  };
  // The elements a selector picks, seen from one of the elements picked so far.
  const relative = (selector) => (node) => {
    const trimmed = selector.trim();
    if (node.nodeType === 9) return node.querySelectorAll(trimmed);
    if (node.nodeType !== 1) return [];
    // Without a space or a combinator before it, it says more about the same element.
    if (!/^[\s>+~]/.test(selector)) return node.matches(trimmed) ? [node] : [];
    if (trimmed.charAt(0) !== '+' && trimmed.charAt(0) !== '~') return node.querySelectorAll(':scope ' + trimmed);
    // A sibling is found from the parent, by the element's place among its children.
    const parent = node.parentElement;
    if (!parent) return [];
    const place = Array.prototype.indexOf.call(parent.children, node) + 1;
    return parent.querySelectorAll(':scope > :nth-child(' + place + ') ' + trimmed);
  };
  const computed = (argument, pseudo) => {
    const colon = argument.indexOf(':');
    if (colon === -1) return null;
    const property = argument.slice(0, colon).trim();
    const wanted = matcher(argument.slice(colon + 1).trim(), true);
    return (node) => node.nodeType === 1 && wanted(getComputedStyle(node, pseudo).getPropertyValue(property).trim());
  };
  // One step of a rule: from the elements picked so far to the ones picked next.
  const step = (part) => {
    const argument = String(part.arg);
    const keep = (test) => (nodes) => nodes.filter(test);
    const each = (find) => (nodes) => {
      const found = new Set();
      for (const node of nodes) for (const next of find(node)) found.add(next);
      return [...found];
    };
    switch (part.type) {
      case 'css-selector':
        return each(relative(argument));
      case 'has-text': {
        const has = matcher(argument, false);
        return keep((node) => has(node.textContent || ''));
      }
      case 'min-text-length': {
        const length = parseInt(argument, 10);
        return length >= 0 ? keep((node) => (node.textContent || '').length >= length) : null;
      }
      case 'matches-path': {
        const path = matcher(argument, false);
        return (nodes) => (path(location.pathname + location.search) ? nodes : []);
      }
      case 'matches-attr': {
        // name, or name=value, either of them plain, quoted or a regular expression.
        const text = argument.trim();
        const first = text.charAt(0);
        let end = text.indexOf('=');
        if (first === '"' || first === "'") end = text.indexOf(first, 1) + 1;
        else if (first === '/') end = (/^\/(?:\\.|[^/\\])+\/[a-z]*/.exec(text) || [text])[0].length;
        if (end <= 0) end = text.length;
        const rest = text.slice(end).trim();
        const name = matcher(unquoted(text.slice(0, end)), true);
        const value = rest.charAt(0) === '=' ? matcher(unquoted(rest.slice(1)), true) : () => true;
        return keep((node) => node.nodeType === 1 && Array.prototype.some.call(node.attributes, (attribute) => name(attribute.name) && value(attribute.value)));
      }
      case 'matches-css': {
        const test = computed(argument, null);
        return test && keep(test);
      }
      case 'matches-css-before': {
        const test = computed(argument, '::before');
        return test && keep(test);
      }
      case 'matches-css-after': {
        const test = computed(argument, '::after');
        return test && keep(test);
      }
      case 'upward': {
        const levels = /^\d+$/.test(argument.trim()) ? parseInt(argument, 10) : 0;
        if (levels) {
          return each((node) => {
            let up = node;
            for (let i = 0; i < levels && up; i += 1) up = up.parentElement;
            return up ? [up] : [];
          });
        }
        return each((node) => {
          const up = node.parentElement && node.parentElement.closest(argument);
          return up ? [up] : [];
        });
      }
      case 'xpath':
        return each((node) => {
          const found = document.evaluate(argument, node, null, XPathResult.ORDERED_NODE_SNAPSHOT_TYPE, null);
          const nodes = [];
          for (let i = 0; i < found.snapshotLength; i += 1) nodes.push(found.snapshotItem(i));
          return nodes;
        });
      default:
        return null;
    }
  };
  // A rule whose steps this script does not all know is left out, not applied in part.
  const rules = [];
  for (const rule of procedural) {
    const steps = Array.isArray(rule.selector) ? rule.selector.map(step) : [];
    if (steps.length && steps.every(Boolean)) rules.push({ steps, action: rule.action || null });
  }
  // Elements are hidden and styled through an attribute that only this page load knows,
  // and a rule for it in the script's stylesheet: the page's own style attributes are
  // left alone, and an element that no longer matches is given back as it was.
  const mark = 'tg-' + Math.random().toString(36).slice(2, 10);
  const marked = new Map();
  let applied = false;
  let pass = 0;
  let nextPass = 0;
  const apply = () => {
    pass = 0;
    const started = performance.now();
    if (!applied) {
      applied = true;
      const marks = ['[' + mark + '="h"]{display:none!important}'];
      rules.forEach((rule, index) => {
        if (rule.action && rule.action.type === 'style' && !/[{}]/.test(rule.action.arg)) {
          marks.push('[' + mark + '="s' + index + '"]{' + rule.action.arg + '}');
        }
      });
      style(marks);
    }
    const now = new Map();
    rules.forEach((rule, index) => {
      let nodes = [document];
      try {
        for (const next of rule.steps) {
          nodes = next(nodes);
          if (!nodes.length) break;
        }
      } catch (e) {
        nodes = [];
      }
      const action = rule.action;
      for (const node of nodes) {
        if (node.nodeType !== 1) continue;
        if (!action) now.set(node, 'h');
        else if (action.type === 'style') now.has(node) || now.set(node, 's' + index);
        else if (action.type === 'remove') node.remove();
        else if (action.type === 'remove-attr') node.removeAttribute(action.arg);
        else if (action.type === 'remove-class') node.classList.remove(action.arg);
      }
    });
    for (const [node, token] of marked) {
      if (now.get(node) === token) continue;
      node.removeAttribute(mark);
      marked.delete(node);
    }
    for (const [node, token] of now) {
      if (marked.get(node) === token) continue;
      node.setAttribute(mark, token);
      marked.set(node, token);
    }
    // A pass that takes long is run less often: at most a tenth of the time goes to them.
    const took = performance.now() - started;
    nextPass = performance.now() + Math.max(100, took * 10);
  };
  const applySoon = () => {
    if (!rules.length || pass) return;
    pass = setTimeout(apply, Math.max(16, nextPass - performance.now()));
  };

  // ---- Generic rules ----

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

  const stop = () => {
    stopped = true;
    // The page's changes still matter to its procedural rules.
    if (!rules.length) observer.disconnect();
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
        style(answer.hide.map((selector) => selector + '{display:none!important}'));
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
    if (!stopped) {
      for (const record of records) {
        if (record.type === 'attributes') read(record.target);
        else for (const node of record.addedNodes) survey(node);
      }
      schedule(WAIT_MS);
    }
    applySoon();
  });
  observer.observe(document, {
    subtree: true,
    childList: true,
    attributes: true,
    attributeFilter: ['class', 'id'],
  });
  if (document.documentElement) survey(document.documentElement);
  schedule(0);
  if (rules.length) {
    apply();
    document.addEventListener('DOMContentLoaded', applySoon);
    window.addEventListener('load', applySoon);
  }
})(/*PROCEDURAL*/ []);
