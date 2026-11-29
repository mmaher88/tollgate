function tollgateNoEval() {
  // noeval(): eval() does nothing.
  tollgateWrap(window, 'eval', () => undefined);
}
