function tollgateRemoveCookie(needle) {
  // remove-cookie([needle]): removes the cookies whose name matches, now and when the
  // page is left.
  const names = tollgatePattern(needle);
  const remove = () => {
    for (const pair of document.cookie.split(';')) {
      const at = pair.indexOf('=');
      const name = (at === -1 ? pair : pair.slice(0, at)).trim();
      if (!name || !names.test(name)) continue;
      const gone = name + '=; expires=Thu, 01 Jan 1970 00:00:00 GMT';
      const labels = window.location.hostname.split('.');
      // A cookie is removed only by the path and domain it was set with.
      for (const path of ['', '; path=/']) {
        document.cookie = gone + path;
        for (let i = 0; i < labels.length - 1; i += 1) {
          const domain = labels.slice(i).join('.');
          document.cookie = gone + path + '; domain=' + domain;
          document.cookie = gone + path + '; domain=.' + domain;
        }
      }
    }
  };
  remove();
  window.addEventListener('beforeunload', remove);
}
