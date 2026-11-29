function tollgateNoWindowOpenIf(pattern, delay, decoy) {
  // no-window-open-if([pattern[, delay[, decoy]]]): window.open does not open a window
  // when its arguments match pattern (! for "do not match"; nothing matches all). With a
  // delay, in seconds, the address is loaded for that long in a hidden frame instead (an
  // <object> when decoy is obj), for pages that check that something opened.
  const wanted = tollgatePattern(pattern, true);
  const seconds = delay === undefined || delay === '' ? NaN : Number(delay);
  tollgateWrap(window, 'open', (target, self, args) => {
    if (!wanted.test(Array.prototype.join.call(args, ' '))) return Reflect.apply(target, self, args);
    if (!(seconds >= 0) || !document.body) return null;
    const element = document.createElement(decoy === 'obj' ? 'object' : 'iframe');
    element.style.cssText = 'height:1px!important;width:1px!important;position:fixed!important;top:-1px!important;';
    element[decoy === 'obj' ? 'data' : 'src'] = args.length ? String(args[0]) : 'about:blank';
    document.body.appendChild(element);
    setTimeout(() => element.remove(), seconds * 1000);
    return (
      element.contentWindow || {
        closed: false,
        close() {},
        focus() {},
        blur() {},
        postMessage() {},
      }
    );
  });
}
