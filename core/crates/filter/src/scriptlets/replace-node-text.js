function tollgateReplaceNodeText(nodeName, pattern, replacement) {
  // replace-node-text(nodeName, pattern, replacement[, name, value]...): replaces what
  // pattern matches in the text of the elements named nodeName, as the page is built.
  if (pattern === undefined || replacement === undefined) return;
  tollgateNodeText(nodeName, pattern, replacement, Array.prototype.slice.call(arguments, 3));
}
