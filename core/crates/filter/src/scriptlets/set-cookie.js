function tollgateSetCookie(name, value, path) {
  // set-cookie(name, value[, path]): records a choice in a cookie for the session, so
  // that the page does not ask for it.
  if (!name || value === undefined || !tollgatePlainValue(value)) return;
  if (/[^!#$%&'*+\-.0-9A-Z[\]^_`a-z|~]/.test(name)) name = encodeURIComponent(name);
  tollgateCookie(name, String(value), { path });
}
