function tollgateNoFetchIf(conditions, body, type) {
  // no-fetch-if([conditions[, body[, type]]]): fetch() does not reach the network for a
  // request whose properties match ("url" unless named, as in "method:POST"; nothing
  // matches all), and answers with an empty 200 instead, or with the body named:
  // emptyObj, emptyArr, true, false or length:a-b. type sets the response's type.
  if (conditions === undefined) return;
  const matches = tollgateRequestMatch(conditions);
  tollgateWrap(window, 'fetch', (target, self, args) => {
    const request = {};
    const read = (from) => {
      for (const name of ['url', 'method', 'mode', 'credentials', 'cache', 'redirect', 'referrer', 'integrity']) {
        try {
          if (from[name] !== undefined) request[name] = String(from[name]);
        } catch (e) {}
      }
    };
    if (args[0] instanceof Request) read(args[0]);
    else request.url = String(args[0]);
    if (args[1] && typeof args[1] === 'object') read(Object.assign({}, args[1], { url: undefined }));
    if (!matches(request)) return Reflect.apply(target, self, args);
    const response = new Response(tollgateFiller(body), { status: 200, statusText: 'OK' });
    try {
      Object.defineProperty(response, 'url', { value: request.url });
      if (type) Object.defineProperty(response, 'type', { value: type });
    } catch (e) {}
    return Promise.resolve(response);
  });
}
