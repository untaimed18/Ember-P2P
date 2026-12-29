// What `RateGraph.svelte` works out before drawing, kept apart so it can be
// tested. A sample is `[down, up]` in bytes per second.

export type RateSample = [number, number];

/** Each sample averaged with the ones just before it, `window` in all.
 *
 *  Peers answer in bursts, so single seconds jump between nothing and several
 *  times the real rate; drawn as they are, one of them sets the scale for the
 *  whole view. The first few, with too little before them, all get the average
 *  of the first `window`, or the oldest second would still do that. */
export function smoothRates(samples: RateSample[], window: number): RateSample[] {
  const full = Math.min(window, samples.length);
  const sum: RateSample = [0, 0];
  for (const [down, up] of samples.slice(0, full)) {
    sum[0] += down;
    sum[1] += up;
  }
  return samples.map((sample, i) => {
    if (i >= full) {
      sum[0] += sample[0] - samples[i - full][0];
      sum[1] += sample[1] - samples[i - full][1];
    }
    return [sum[0] / full, sum[1] / full];
  });
}

const STEPS = [1, 1.5, 2, 3, 4, 5, 6, 8, 10, 15, 20, 30, 40, 50, 60, 80, 100, 150, 200, 300, 400, 500, 600, 800, 1024];

/** The top of the axis for a view whose highest rate is `peak`: a round number
 *  in the units rates are shown in, and at least 1 KB/s so an idle line sits on
 *  the floor instead of filling the chart with noise. */
export function rateScale(peak: number): number {
  let unit = 1024;
  while (peak > unit * 1024) unit *= 1024;
  return unit * (STEPS.find((step) => step * unit >= peak) ?? 1024);
}

/** Unix seconds a sample stands for. `end` is the time of the newest second;
 *  the newest minute is the last one that was over by then. */
export function sampleTime(range: 'recent' | 'hour', end: number, count: number, index: number): number {
  const back = count - 1 - index;
  return range === 'recent' ? end - back : (Math.floor(end / 60) - 1 - back) * 60;
}
