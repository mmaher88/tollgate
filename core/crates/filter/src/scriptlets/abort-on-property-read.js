function tollgateAbortOnPropertyRead(chain) {
  // abort-on-property-read(chain): a script that reads the property is stopped there.
  if (!chain) return;
  const abort = tollgateAbort();
  tollgateOnOwner(chain, (owner, name) => {
    const own = Object.getOwnPropertyDescriptor(owner, name);
    if (own && !own.configurable) return;
    Object.defineProperty(owner, name, {
      configurable: true,
      get() {
        abort();
      },
      set() {},
    });
  });
}
