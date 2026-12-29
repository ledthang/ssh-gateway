// Keeps only the most recent request in a series current. `begin` starts a
// request and `capture` observes the current one; both return a check that
// turns false once a newer request starts or the series is invalidated, so late
// responses cannot overwrite newer state.
function createLatest() {
  let generation = 0;
  const check = mine => () => mine === generation;
  return {
    get generation() {
      return generation;
    },
    begin() {
      return check(++generation);
    },
    capture() {
      return check(generation);
    },
    invalidate() {
      generation++;
    }
  };
}

export { createLatest };
