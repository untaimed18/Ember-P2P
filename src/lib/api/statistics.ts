import { invoke } from '@tauri-apps/api/core';

export interface TransferStats {
  session_downloaded: number;
  session_uploaded: number;
  session_down_overhead: number;
  session_up_overhead: number;
  session_down_rate: number;
  session_up_rate: number;
  /** The highest rates shown this session. */
  session_peak_down_rate: number;
  session_peak_up_rate: number;
  /** Passed on between friends; not in `session_uploaded`. */
  session_relayed: number;
  session_completed_down: number;
  session_completed_up: number;
  session_start_time: number;
  /** Seconds Ember has been running, sleep left out (prefer over wall-clock math). */
  session_elapsed_secs: number;
  cum_downloaded: number;
  cum_uploaded: number;
  cum_relayed: number;
  cum_down_overhead: number;
  cum_up_overhead: number;
  cum_conn_time: number;
  cum_completed_down: number;
  cum_completed_up: number;
  stat_last_reset: number;
  overhead_server: number;
  overhead_kad: number;
  overhead_source_exchange: number;
  overhead_file_request: number;
  overhead_epx: number;
  overhead_ember_dht: number;
  /** Payload rates for the graph; absent from a backend that predates it. */
  rate_history?: RateHistory;
}

/** Recent rates, oldest first. Each sample is `[down, up]` in bytes/second. */
export interface RateHistory {
  /** Unix seconds of the newest sample in `recent`; 0 until the network runs. */
  recent_end: number;
  /** About one sample a second, the last five minutes. */
  recent: [number, number][];
  /** One average per completed minute, the last hour. */
  minutes: [number, number][];
  /** The minute under way. */
  minute?: [number, number];
}

export async function getStatistics(): Promise<TransferStats> {
  return invoke('get_statistics');
}
