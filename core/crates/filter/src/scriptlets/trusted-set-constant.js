function tollgateTrustedSetConstant(chain, value, shape) {
  // trusted-set-constant(chain, value[, shape]): like set-constant, with any text, any
  // number, or any JSON value written as {"value": ...}.
  tollgateConstant(chain, value, shape, true);
}
