function tollgateRemoveNodeText(nodeName, condition) {
  // remove-node-text(nodeName[, condition[, name, value]...]): empties the text of the
  // elements named nodeName whose text matches condition, as the page is built: an
  // inline script emptied this way does not run.
  tollgateNodeText(nodeName, '', '', ['condition', condition === undefined ? '' : condition].concat(Array.prototype.slice.call(arguments, 2)));
}
