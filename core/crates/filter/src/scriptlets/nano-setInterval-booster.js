function tollgateNanoSetIntervalBooster(needle, delay, boost) {
  // nano-setInterval-booster([needle[, delay[, boost]]]): a setInterval call whose callback's text
  // matches needle and whose delay is the one given (1000 when left out, * for any) gets
  // its delay multiplied by boost (0.05 when left out, between 0.001 and 50), so that a
  // countdown the page makes the visitor wait for runs out sooner.
  let factor = boost === undefined || boost === '' ? 0.05 : Number(boost);
  if (!(factor > 0)) factor = 0.05;
  factor = Math.min(Math.max(factor, 0.001), 50);
  const wanted = delay === undefined || delay === '' ? '1000' : delay;
  tollgateTimer('setInterval', needle, wanted, (args, wait) => {
    args[1] = wait * factor;
  });
}
