function tollgateNoEvalIf(needle) {
  // noeval-if([needle]): eval() does nothing for code that matches needle.
  const code = tollgatePattern(needle);
  tollgateWrap(window, 'eval', (target, self, args) => {
    if (code.test(String(args[0]))) return undefined;
    return Reflect.apply(target, self, args);
  });
}
