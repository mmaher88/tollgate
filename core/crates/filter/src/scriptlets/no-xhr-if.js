function tollgateNoXhrIf(conditions, body) {
  // no-xhr-if([conditions[, body]]): an XMLHttpRequest whose properties match ("url"
  // unless named, as in "method:POST"; nothing matches all) does not reach the network
  // and completes with an empty 200 instead, or with the body named as for no-fetch-if.
  if (conditions === undefined) return;
  const matches = tollgateRequestMatch(conditions);
  const held = new WeakMap();
  const Native = window.XMLHttpRequest;
  if (typeof Native !== 'function') return;
  window.XMLHttpRequest = class extends Native {
    open(method, url) {
      const request = { method: String(method), url: String(url) };
      if (matches(request)) held.set(this, request);
      else held.delete(this);
      return super.open.apply(this, arguments);
    }

    send() {
      const request = held.get(this);
      if (!request) return super.send.apply(this, arguments);
      const text = tollgateFiller(body);
      let response = text;
      if (this.responseType === 'json') {
        try {
          response = JSON.parse(text || '{}');
        } catch (e) {
          response = {};
        }
      } else if (this.responseType === 'arraybuffer') {
        response = new ArrayBuffer(0);
      } else if (this.responseType === 'blob') {
        response = new Blob([text]);
      } else if (this.responseType === 'document') {
        response = new DOMParser().parseFromString(text, 'text/html');
      }
      const textual = this.responseType === '' || this.responseType === 'text';
      let address = request.url;
      try {
        address = new URL(request.url, window.location.href).href;
      } catch (e) {}
      const answered = {
        readyState: 4,
        status: 200,
        statusText: 'OK',
        responseURL: address,
        response,
        responseText: textual ? text : '',
        responseXML: this.responseType === 'document' ? response : null,
      };
      for (const name of Object.keys(answered)) {
        Object.defineProperty(this, name, { configurable: true, value: answered[name] });
      }
      Promise.resolve().then(() => {
        for (const event of ['readystatechange', 'load', 'loadend']) this.dispatchEvent(new Event(event));
      });
      return undefined;
    }

    getResponseHeader(name) {
      if (!held.has(this)) return super.getResponseHeader(name);
      return String(name).toLowerCase() === 'content-type' ? 'text/plain' : null;
    }

    getAllResponseHeaders() {
      if (!held.has(this)) return super.getAllResponseHeaders();
      return 'content-type: text/plain\r\n';
    }
  };
}
