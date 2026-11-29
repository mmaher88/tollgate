function tollgateRemoveClass(names, selector, behavior) {
  // remove-class(names[, selector[, behavior]]): removes the classes (separated by |)
  // from the elements the selector matches, or from every element that has one.
  // behavior: asap, complete, stay.
  const classes = String(names || '').split(/\s*\|\s*/).filter(Boolean);
  if (!classes.length) return;
  const where = selector || classes.map((name) => '.' + CSS.escape(name)).join(',');
  tollgateSweep(
    () => {
      let elements = [];
      try {
        elements = document.querySelectorAll(where);
      } catch (e) {}
      for (const element of elements) {
        for (const name of classes) {
          if (element.classList.contains(name)) element.classList.remove(name);
        }
      }
    },
    behavior,
    ['class']
  );
}
