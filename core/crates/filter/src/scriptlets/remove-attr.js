function tollgateRemoveAttr(names, selector, behavior) {
  // remove-attr(names[, selector[, behavior]]): removes the attributes (separated by |)
  // from the elements the selector matches, or from every element that has one.
  // behavior: asap, complete, stay.
  const attributes = String(names || '').split(/\s*\|\s*/).filter(Boolean);
  if (!attributes.length) return;
  const where = selector || attributes.map((name) => '[' + CSS.escape(name) + ']').join(',');
  tollgateSweep(
    () => {
      let elements = [];
      try {
        elements = document.querySelectorAll(where);
      } catch (e) {}
      for (const element of elements) {
        for (const name of attributes) {
          if (element.hasAttribute(name)) element.removeAttribute(name);
        }
      }
    },
    behavior,
    attributes
  );
}
