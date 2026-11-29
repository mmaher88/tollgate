function tollgateAddEventListenerDefuser(type, pattern) {
  // addEventListener-defuser([type[, pattern]]): a listener is not added when the event's
  // name matches type and the listener's text matches pattern.
  if (!type && !pattern) return;
  const types = tollgatePattern(type);
  const listeners = tollgatePattern(pattern);
  const sourceOf = Function.prototype.toString;
  tollgateWrap(EventTarget.prototype, 'addEventListener', (target, self, args) => {
    const listener = args[1];
    let source = '';
    try {
      if (typeof listener === 'function') source = sourceOf.call(listener);
      else if (listener && typeof listener.handleEvent === 'function') source = sourceOf.call(listener.handleEvent);
      else source = String(listener);
    } catch (e) {}
    if (types.test(String(args[0])) && listeners.test(source)) return undefined;
    return Reflect.apply(target, self, args);
  });
}
