function tollgateTrustedSetSessionStorageItem(key, value) {
  // trusted-set-session-storage-item(key, value): writes any value
  // into sessionStorage, or with the value $remove$, removes the item.
  tollgateStorage('sessionStorage', key, value, true);
}
