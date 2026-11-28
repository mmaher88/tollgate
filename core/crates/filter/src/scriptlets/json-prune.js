function tollgateJsonPrune(prune, needles, stackNeedle) {
  // json-prune(paths[, needed paths[, stack]]): removes the properties the paths name
  // (separated by spaces) from every object JSON.parse and Response.json() produce, when
  // all the needed paths are present. In a path, [] stands for every element of an
  // array, {} for every property of an object and * for either.
  const paths = (list) =>
    String(list || '')
      .split(/\s+/)
      .filter(Boolean)
      .map((path) => path.split('.'));
  const unwanted = paths(prune);
  const needed = paths(needles);
  if (!unwanted.length) return;
  const stack = tollgatePattern(stackNeedle);
  // Calls found(owner, key) for every property the path leads to; true when any.
  const follow = (owner, path, at, found) => {
    if (owner === null || typeof owner !== 'object') return false;
    const list = Array.isArray(owner);
    const step = path[at];
    let keys;
    if (step === '[]') keys = list ? Object.keys(owner) : [];
    else if (step === '{}') keys = list ? [] : Object.keys(owner);
    else if (step === '*') keys = Object.keys(owner);
    else keys = Object.prototype.hasOwnProperty.call(owner, step) ? [step] : [];
    // From the end, so that removing an element does not move the ones still to come.
    keys.reverse();
    let any = false;
    for (const key of keys) {
      if (at === path.length - 1) {
        found(owner, key);
        any = true;
      } else if (follow(owner[key], path, at + 1, found)) {
        any = true;
      }
    }
    return any;
  };
  const pruned = (value) => {
    try {
      if (stackNeedle && !stack.test(new Error().stack || '')) return value;
      for (const path of needed) {
        if (!follow(value, path, 0, () => {})) return value;
      }
      for (const path of unwanted) {
        follow(value, path, 0, (owner, key) => {
          if (Array.isArray(owner)) owner.splice(Number(key), 1);
          else delete owner[key];
        });
      }
    } catch (e) {}
    return value;
  };
  tollgateWrap(JSON, 'parse', (target, self, args) => pruned(Reflect.apply(target, self, args)));
  tollgateWrap(Response.prototype, 'json', (target, self, args) => Reflect.apply(target, self, args).then(pruned));
}
