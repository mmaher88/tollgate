function tollgateNoSetTimeoutIf(needle, delay) {
  // no-setTimeout-if([needle[, delay]]): a setTimeout call whose callback's text matches needle,
  // and whose delay matches if one is given, does nothing when its time comes. A leading
  // ! on either means "does not match".
  if (needle === undefined && delay === undefined) return;
  tollgateTimer('setTimeout', needle, delay, (args) => {
    args[0] = function () {};
  });
}
