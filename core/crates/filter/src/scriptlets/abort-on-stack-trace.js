function tollgateAbortOnStackTrace(chain, needle) {
  // abort-on-stack-trace(chain, needle): a script that reads or writes the property is
  // stopped there when the call stack at that moment matches needle.
  if (!chain) return;
  const abort = tollgateAbort();
  const stack = tollgatePattern(needle);
  tollgateWatch(chain, () => {
    if (stack.test(new Error().stack || '')) abort();
  });
}
