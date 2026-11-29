function tollgateAbortCurrentScript(chain, needle, context) {
  // abort-current-script(chain[, needle[, context]]): a script element that reads or
  // writes the property is stopped there, when its text matches needle and, if context
  // is given, its address matches that.
  if (!chain) return;
  const abort = tollgateAbort();
  const text = tollgatePattern(needle);
  const address = tollgatePattern(context);
  const own = document.currentScript;
  tollgateWatch(chain, () => {
    const script = document.currentScript;
    if (!(script instanceof HTMLScriptElement) || script === own) return;
    if (context && !address.test(script.src)) return;
    let content = script.textContent;
    if (!content.trim() && script.src.slice(0, 5) === 'data:') {
      // A script in a data: address is as good as inline.
      const comma = script.src.indexOf(',');
      const body = script.src.slice(comma + 1);
      try {
        content = /;base64$/i.test(script.src.slice(0, comma)) ? atob(body) : decodeURIComponent(body);
      } catch (e) {}
    }
    if (text.test(content)) abort();
  });
}
