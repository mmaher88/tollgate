function tollgateSetSessionStorageItem(key, value) {
  // set-session-storage-item(key, value): writes one of the values consent is recorded with
  // into sessionStorage, or with the value $remove$, removes the item.
  tollgateStorage('sessionStorage', key, value, false);
}
