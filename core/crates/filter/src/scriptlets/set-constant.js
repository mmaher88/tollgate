function tollgateSetConstant(chain, value, shape) {
  // set-constant(chain, value[, shape]): the property always reads as the value, one of
  // undefined, false, true, null, yes, no, emptyStr, emptyArr, emptyObj, noopFunc,
  // trueFunc, falseFunc, noopPromiseResolve, noopPromiseReject or a small number. shape:
  // asFunction, asCallback, asResolved or asRejected.
  tollgateConstant(chain, value, shape, false);
}
