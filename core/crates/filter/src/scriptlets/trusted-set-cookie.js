function tollgateTrustedSetCookie(name, value, expires, path) {
  // trusted-set-cookie(name, value[, expires[, path[, option, value]...]]): sets a cookie
  // to any value. expires: 1day, 1year, a number of seconds from now, or nothing for the
  // session. Options: reload, domain, dontOverwrite.
  if (!name || value === undefined) return;
  const options = { path, secure: true };
  for (let i = 4; i + 1 < arguments.length; i += 2) {
    const flag = arguments[i + 1];
    if (arguments[i] === 'reload') options.reload = flag !== '0' && flag !== 'false';
    else if (arguments[i] === 'dontOverwrite') options.keep = flag !== '0' && flag !== 'false';
    else if (arguments[i] === 'domain') options.domain = flag;
  }
  if (options.domain && /^\/.+\/$/.test(options.domain)) {
    let found = null;
    try {
      found = new RegExp(options.domain.slice(1, -1)).exec(window.location.hostname);
    } catch (e) {}
    options.domain = found ? found[0] : '';
  }
  if (expires !== undefined && expires !== '') {
    const when = new Date();
    if (expires === '1day') when.setDate(when.getDate() + 1);
    else if (expires === '1year') when.setFullYear(when.getFullYear() + 1);
    else if (/^\d+$/.test(expires)) when.setSeconds(when.getSeconds() + Number(expires));
    else return;
    options.expires = when;
  }
  tollgateCookie(String(name), tollgateMoment(value), options);
}
