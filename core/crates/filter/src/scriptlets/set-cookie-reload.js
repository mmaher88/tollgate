function tollgateSetCookieReload(name, value, path) {
  // set-cookie-reload(name, value[, path]): like set-cookie, and loads the page again
  // once, for pages that read the cookie only as they load.
  if (!name || value === undefined || !tollgatePlainValue(value)) return;
  if (/[^!#$%&'*+\-.0-9A-Z[\]^_`a-z|~]/.test(name)) name = encodeURIComponent(name);
  tollgateCookie(name, String(value), { path, reload: true });
}
