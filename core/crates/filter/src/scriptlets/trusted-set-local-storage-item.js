function tollgateTrustedSetLocalStorageItem(key, value) {
  // trusted-set-local-storage-item(key, value): writes any value
  // into localStorage, or with the value $remove$, removes the item.
  tollgateStorage('localStorage', key, value, true);
}
