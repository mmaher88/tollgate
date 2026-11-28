function tollgateTrustedSetCookieReload(name, value, expires, path) {
  // trusted-set-cookie-reload(name, value[, expires[, path]]): like trusted-set-cookie,
  // and loads the page again once.
  const rest = Array.prototype.slice.call(arguments, 4);
  tollgateTrustedSetCookie(name, value, expires === undefined ? '' : expires, path === undefined ? '' : path, 'reload', '1', ...rest);
}
