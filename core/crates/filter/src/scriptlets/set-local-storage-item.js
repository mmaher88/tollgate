function tollgateSetLocalStorageItem(key, value) {
  // set-local-storage-item(key, value): writes one of the values consent is recorded with
  // into localStorage, or with the value $remove$, removes the item.
  tollgateStorage('localStorage', key, value, false);
}
