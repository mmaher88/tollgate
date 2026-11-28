function tollgateAbortOnPropertyWrite(chain) {
  // abort-on-property-write(chain): a script that assigns the property is stopped there.
  if (!chain) return;
  const abort = tollgateAbort();
  tollgateOnOwner(chain, (owner, name) => {
    const own = Object.getOwnPropertyDescriptor(owner, name);
    if (own && !own.configurable) return;
    let value;
    try {
      value = owner[name];
    } catch (e) {}
    Object.defineProperty(owner, name, {
      configurable: true,
      get() {
        return value;
      },
      set() {
        abort();
      },
    });
  });
}
