import { get, writable } from 'svelte/store';
import { listen } from '@tauri-apps/api/event';
import type { UnlistenFn } from '@tauri-apps/api/event';
import type { DegradedReason, NetworkStats, ServerLogLine } from '$lib/types';
import { getNetworkFatalErrors, getNetworkStats } from '$lib/api/kad';
import { getServerLog } from '$lib/api/server';
import { relatedSearchSupported as apiRelatedSearchSupported } from '$lib/api/search';
import { isAppVisible, withTimeout } from '$lib/utils';
import { removeToast, toastsFor } from '$lib/stores/toast';
import { showMutableNotice } from '$lib/mutedNotices';
import { appendServerLog, hydrateServerLog } from '$lib/stores/serverLog';
import { friendDisplayName } from '$lib/stores/friends';
import { notify } from '$lib/notifications';
import {
  describePeer,
  parseSharesBrowsed,
  sharesBrowsedToastDue,
  type SharesBrowsedNotice,
} from '$lib/sharesBrowsed';
import * as m from '$lib/paraglide/messages';
import { translateError } from '$lib/i18n';

const { addToast, toast, toastError, toastSuccess, toastWarning } = toastsFor('network');

const STALE_NETWORK_MS = 12_000;
const KNOWN_NETWORK_STATUSES = new Set<NetworkStats['status']>([
  'disconnected',
  'connecting',
  'connected',
]);

function narrowNetworkStatus(raw: unknown): NetworkStats['status'] | undefined {
  return typeof raw === 'string' && (KNOWN_NETWORK_STATUSES as Set<string>).has(raw)
    ? (raw as NetworkStats['status'])
    : undefined;
}

export const networkStats = writable<NetworkStats>({
  connected_peers: 0,
  upload_speed: 0,
  download_speed: 0,
  total_uploaded: 0,
  total_downloaded: 0,
  status: 'disconnected',
  external_ip: '',
  firewalled: false,
  buddy_status: 'none',
  upnp_mapped: false,
  stores_acknowledged: 0,
  kad_users_estimate: 0,
  tcp_status: 'Unknown',
  udp_status: 'Unknown',
  nat_type: 'Unknown',
  ember_peers: 0,
  epx_sources_received: 0,
  stun_keepalive_active: false,
  public_udp_port: 0,
  public_tcp_port: 0,
  tcp_mapping_hold_ok: false,
  ember_dht_contacts: 0,
  ember_dht_verified_contacts: 0,
  stale: false,
  degraded: false,
  degraded_reason: undefined,
  last_update_at: 0,
  last_poll_ok_at: 0,
});

export const networkError = writable<string | null>(null);
/** Whether the current `networkError` is one a successful connect resolves. */
let networkErrorIsTransient = false;
export type ServerStatus = 'connected' | 'connecting' | 'disconnected';
export const serverStatus = writable<ServerStatus>('disconnected');
const KNOWN_SERVER_STATUSES = new Set<ServerStatus>(['connected', 'connecting', 'disconnected']);

/**
 * Whether the connected eD2k server can answer a co-share request, which is
 * what "Find related files" needs and what eMule greys its menu item on
 * (`CanSearchRelatedFiles()`).
 *
 * Re-read whenever the server status moves, since that is when the capability
 * changes in practice: the backend takes the flag from the login handshake and
 * clears it on disconnect. A server that changed its advertised capabilities
 * mid-session without a reconnect would leave this stale until the next status
 * change — harmless, because the planner reads the live flag and withholds the
 * co-share request regardless of what the menu offered.
 *
 * `null` is "not answered yet", and callers treat it as allowed rather than
 * unsupported. This started life as a plain `false` default, which meant any
 * failed read — a dropped IPC, or a frontend running ahead of a backend that
 * does not have the command yet — greyed out "Find related files" everywhere
 * for the rest of the session, with a tooltip blaming the server. Nothing
 * about a failed read says the server can't answer, and letting the click
 * through costs nothing: the planner reads the live flag and is the one that
 * decides.
 */
export const relatedSearchSupported = writable<boolean | null>(null);
let lastServerStatus: ServerStatus = 'disconnected';

async function refreshRelatedSearchSupport() {
  try {
    relatedSearchSupported.set(await apiRelatedSearchSupported());
  } catch {
    relatedSearchSupported.set(null);
  }
}

/** Publish a server status, re-reading the co-share capability when it moves. */
function setServerStatus(next: ServerStatus, force = false) {
  const moved = lastServerStatus !== next;
  lastServerStatus = next;
  serverStatus.set(next);
  if (moved || force) void refreshRelatedSearchSupport();
}

function narrowServerStatus(raw: unknown): ServerStatus | undefined {
  return typeof raw === 'string' && (KNOWN_SERVER_STATUSES as Set<string>).has(raw)
    ? (raw as ServerStatus)
    : undefined;
}

/** Inbound TCP proven by something other than a UPnP forward: the firewall
 *  check's connect-back, or a HighID from the eD2K server. */
export function reachableWithoutUpnp(
  stats: Pick<NetworkStats, 'tcp_status' | 'ed2k_low_id'>,
): boolean {
  return stats.tcp_status === 'Open' || stats.ed2k_low_id === false;
}

/** The firewall verdict rests on a check: KAD's TCP check has answered, or an
 *  eD2K server gave a HighID or LowID. Until then `firewalled` is only a guess
 *  from whether UPnP mapped. */
export function firewallVerdictKnown(
  stats: Pick<NetworkStats, 'tcp_status' | 'ed2k_low_id'>,
): boolean {
  return stats.tcp_status === 'Open' || stats.tcp_status === 'Firewalled' || typeof stats.ed2k_low_id === 'boolean';
}

// How long a failed first UPnP result waits for that proof before it warns.
// The firewall check and an eD2K login normally settle within a minute or two
// of start-up, so a user who forwards ports by hand (often through a VPN)
// never sees a warning that does not apply to them.
export const UPNP_WARNING_GRACE_MS = 3 * 60_000;

let initialized = false;
let unlisteners: UnlistenFn[] = [];
let lastEventUpdate = 0;
let lastPollOkAt = 0;
// Bumped by `cleanupNetworkStore`. `initNetworkStore` snapshots this at the
// start of its async setup and checks it again after every await point, so
// a cleanup that runs while init is still registering listeners / awaiting
// the initial `getNetworkStats()` (dev HMR remount, or any rapid
// reinit/teardown cycle) can't leave orphaned listeners installed or write
// stale data into a store that's already been reset.
let storeEpoch = 0;
// Last UPnP mapped state we surfaced, so we only toast on transitions.
// `null` until the backend's startup `upnp-status` event arrives: that first
// event sets the baseline (a warning if it failed and nothing else shows we
// are reachable, silence if it succeeded — working UPnP is the expected case
// and shouldn't pop a toast). Later events are real changes (recovery / loss).
let lastUpnpMapped: boolean | null = null;
let lastUpnpStoodDown = false;
// Id of the current sticky UPnP failure toast (if any). UPnP-failure toasts
// don't auto-dismiss — port forwarding is broken until the user acts, so the
// warning must persist until they close it. We track the id so we can retract
// the stale warning ourselves once the mapping recovers, instead of leaving a
// permanent "UPnP failed" toast next to a "restored" one.
let upnpToastId: number | null = null;
// Whether the live warning is the start-up failure, which proof of
// reachability retracts. A "lost" warning is not: the proof it would be
// checked against was most likely earned through the forward that just went.
let upnpToastRetractable = false;
// Whether a UPnP warning reached the user this session, so "restored" is only
// said to someone who was told something was wrong.
let upnpWarningShown = false;
// The start-up failure warning waiting out `UPNP_WARNING_GRACE_MS`, and the
// watch that cancels or retracts it once peers are shown to reach us.
let upnpWarningTimer: ReturnType<typeof setTimeout> | null = null;
let upnpReachUnsubscribe: (() => void) | null = null;

function clearUpnpToast() {
  if (upnpToastId !== null) {
    removeToast(upnpToastId);
    upnpToastId = null;
  }
  upnpToastRetractable = false;
}

function showUpnpWarning(message: string, retractable: boolean) {
  clearUpnpToast();
  const id = showMutableNotice('upnp_failed', () => addToast('warning', message, 0));
  if (id < 0) return;
  upnpToastId = id;
  upnpToastRetractable = retractable;
  upnpWarningShown = true;
}

function stopUpnpReachWatch() {
  if (upnpWarningTimer !== null) {
    clearTimeout(upnpWarningTimer);
    upnpWarningTimer = null;
  }
  upnpReachUnsubscribe?.();
  upnpReachUnsubscribe = null;
}

/** Warn that UPnP could not forward the ports, unless something else shows
 *  peers can reach us: now, within the grace period, or after the warning is
 *  up, in which case it is taken down again. */
function warnUpnpFailedUnlessReachable(message: string) {
  stopUpnpReachWatch();
  clearUpnpToast();
  if (reachableWithoutUpnp(get(networkStats))) return;
  const epoch = storeEpoch;
  upnpWarningTimer = setTimeout(() => {
    upnpWarningTimer = null;
    if (epoch !== storeEpoch) return;
    showUpnpWarning(message, true);
  }, UPNP_WARNING_GRACE_MS);
  // The synchronous first call sees the value checked just above.
  upnpReachUnsubscribe = networkStats.subscribe((stats) => {
    if (!reachableWithoutUpnp(stats)) return;
    stopUpnpReachWatch();
    if (upnpToastRetractable) clearUpnpToast();
  });
}

// Bumped by every `server-status-changed` event. A stats read snapshots it
// before awaiting, and one that resolves after a bump carries the server state
// from before that event, so its status and HighID/LowID must not land.
let serverStatusEventSeq = 0;

/** `stats` with the server fields kept from `current` when the read started
 *  before the latest server event. */
function withoutStaleServerFields(
  stats: NetworkStats,
  current: NetworkStats,
  seqAtStart: number,
): NetworkStats {
  if (seqAtStart === serverStatusEventSeq) return stats;
  return { ...stats, server_status: current.server_status, ed2k_low_id: current.ed2k_low_id };
}

function syncServerStatus(stats: NetworkStats, seqAtStart: number) {
  if (seqAtStart !== serverStatusEventSeq) return;
  const s = stats.server_status;
  if (s === 'connected' || s === 'connecting' || s === 'disconnected') {
    setServerStatus(s);
  }
}

// Fatal errors already shown: one that fires while the listeners are going up
// arrives as an event and again from the backend's record of them.
const shownFatalErrors = new Set<string>();

function showFatalNetworkError(payload: unknown) {
  if (typeof payload === 'string') {
    if (shownFatalErrors.has(payload)) return;
    shownFatalErrors.add(payload);
  }
  const translated = typeof payload === 'string'
    ? translateError(payload, payload)
    : m.error_network_task_panicked();
  networkErrorIsTransient = false;
  networkError.set(translated);
  // Sticky: the network stays down until a restart, so the notice must
  // stay until the user dismisses it.
  addToast('error', m.toast_network_stopped({ message: translated }), 0);
}

/** When the last "someone viewed your shared files" toast was shown. */
let lastSharesBrowsedToastAt = 0;

/** The sentence for a browse of our shares, naming the peer as `who`. */
function sharesBrowsedLine(notice: SharesBrowsedNotice, who: string): string {
  if (notice.via === 'friend') {
    return notice.allowed
      ? m.shares_browsed_friend({ name: who })
      : m.shares_browsed_friend_refused({ name: who });
  }
  return notice.allowed
    ? m.shares_browsed_peer({ who })
    : m.shares_browsed_peer_refused({ who });
}

let lastNetworkUpdate = 0;

/** Prefer a known TCP/UDP result over a stale Unknown from poll/events. */
function preferFirewallStatus(incoming: string | undefined, current: string | undefined): string {
  const next = incoming || current || 'Unknown';
  if (
    (current === 'Open' || current === 'Firewalled') &&
    (!incoming || incoming === 'Unknown')
  ) {
    return current;
  }
  return next;
}

function withDerivedNetworkState(stats: NetworkStats, now = Date.now()): NetworkStats {
  const newestUpdate = Math.max(lastEventUpdate, lastPollOkAt, lastNetworkUpdate);
  const stale = newestUpdate > 0 && now - newestUpdate > STALE_NETWORK_MS;
  const tcpStatus = stats.tcp_status || 'Unknown';
  const udpStatus = stats.udp_status || 'Unknown';

  let degraded = false;
  // Stable reason code, localized at render time (see `degradedReasonText` in
  // `$lib/i18n`). The store must not embed a display string here, otherwise it
  // would be frozen in whatever locale was active when the status last changed.
  let degradedReason: DegradedReason | undefined;

  if (stale) {
    degraded = true;
    degradedReason = 'stale';
  } else if (
    stats.status === 'connected' &&
    (stats.firewalled || tcpStatus === 'Firewalled' || udpStatus === 'Firewalled')
  ) {
    degraded = true;
    degradedReason = 'limited';
  } else if (stats.status === 'connecting' && !stats.external_ip) {
    degraded = true;
    degradedReason = 'establishing';
  }

  return {
    ...stats,
    tcp_status: tcpStatus,
    udp_status: udpStatus,
    stale,
    degraded,
    degraded_reason: degradedReason,
    last_update_at: newestUpdate,
    last_poll_ok_at: lastPollOkAt,
  };
}

export async function initNetworkStore() {
  if (initialized) return;
  initialized = true;
  const myEpoch = storeEpoch;

  const registered: UnlistenFn[] = [];
  try {
    registered.push(await listen<string>('network-status', (event) => {
      const status = narrowNetworkStatus(event.payload);
      if (!status) return;
      // The KAD bootstrap warning has no matching "resolved" event and recovers
      // on its own, so a successful connect is the only signal to clear it. It
      // marks itself `transient` for exactly this reason — the port-in-use
      // warning also fires during startup and must NOT be cleared, or it would
      // vanish seconds after appearing while uploads stay broken all session.
      if (status === 'connected' && networkErrorIsTransient) {
        networkErrorIsTransient = false;
        networkError.set(null);
      }
      lastEventUpdate = Date.now();
      lastNetworkUpdate = lastEventUpdate;
      // The backend sends Connecting and Connected only: 'disconnected' is
      // the state before the network has started, which no event announces.
      networkStats.update((s) => withDerivedNetworkState({ ...s, status }));
    }));
    registered.push(await listen<{ firewalled: boolean; external_ip: string; tcp_status?: string; udp_status?: string }>('firewall-status', (event) => {
      const p = event.payload;
      // Defensive: this event only ever comes from our own backend, but a
      // malformed/partial payload shouldn't be able to stamp non-string
      // garbage into `external_ip` or flip `firewalled` to a truthy
      // non-boolean — validate shape like `narrowNetworkStatus` does above.
      if (!p || typeof p.firewalled !== 'boolean' || typeof p.external_ip !== 'string') return;
      lastEventUpdate = Date.now();
      lastNetworkUpdate = lastEventUpdate;
      networkStats.update((s) => ({
        ...withDerivedNetworkState({
          ...s,
          firewalled: p.firewalled,
          external_ip: p.external_ip,
          tcp_status: preferFirewallStatus(p.tcp_status, s.tcp_status),
          udp_status: preferFirewallStatus(p.udp_status, s.udp_status),
        }),
      }));
    }));
    // UPnP port-mapping outcome. Emitted once at network start-up and again
    // whenever the mapped state flips during the periodic maintenance tick
    // (recovery after a retry, or loss after a router reboot). We keep
    // `upnp_mapped` in the store fresh from here so the KAD-page tile updates
    // immediately, and toast the user when automatic forwarding isn't working
    // so they can set up manual port forwarding if peers can't reach them.
    // `stood_down` is set while the backend has removed forwards that could
    // not reach this computer; that needs nothing from the user.
    registered.push(await listen<{
      mapped: boolean;
      gateway_found: boolean;
      stood_down: boolean;
      tcp_port: number;
      udp_port: number;
    }>('upnp-status', (event) => {
      const p = event.payload;
      // Same defensive shape check as `firewall-status` above — `mapped` in
      // particular drives both the store and the toast branches below, so a
      // missing/non-boolean payload must bail before either runs.
      if (!p || typeof p.mapped !== 'boolean') return;
      // Ignore provisional "still setting up" events so a deferred UPnP
      // `setup()` cannot sticky-toast a false failure before the real result.
      if ((p as { pending?: boolean }).pending === true) return;
      lastEventUpdate = Date.now();
      lastNetworkUpdate = lastEventUpdate;
      const mapped = p.mapped;
      const gateway_found = p.gateway_found === true;
      const stoodDown = p.stood_down === true;
      const tcp_port = typeof p.tcp_port === 'number' ? p.tcp_port : 0;
      const udp_port = typeof p.udp_port === 'number' ? p.udp_port : 0;
      networkStats.update((s) =>
        withDerivedNetworkState({ ...s, upnp_mapped: mapped, upnp_stood_down: stoodDown }),
      );

      // Failure toasts are sticky (duration 0): they stay until the user
      // dismisses them with the X. Only one is ever live at a time — replace
      // any previous one so the message always reflects the latest state.
      if (stoodDown) {
        stopUpnpReachWatch();
        clearUpnpToast();
      } else if (lastUpnpMapped === null || lastUpnpStoodDown) {
        // First report this session establishes the baseline, and so does the
        // first after a stand-down ends: the forwards are being set up afresh.
        // On a failure UPnP stays enabled and the backend keeps retrying the
        // mapping in the background (the `maintain` tick), so the message
        // points the user at manual port forwarding as a fallback rather than
        // claiming UPnP was turned off. If a later retry succeeds, the
        // recovery branch below retracts this warning.
        if (!mapped) {
          warnUpnpFailedUnlessReachable(
            gateway_found
              ? m.upnp_alert_failed_rejected({ tcp: tcp_port, udp: udp_port })
              : m.upnp_alert_failed_no_gateway({ tcp: tcp_port, udp: udp_port })
          );
        }
      } else if (mapped !== lastUpnpMapped) {
        if (mapped) {
          // Recovered: retract the lingering failure warning, and confirm it
          // to anyone who was told something was wrong.
          stopUpnpReachWatch();
          clearUpnpToast();
          if (upnpWarningShown) toastSuccess(m.upnp_alert_restored());
          upnpWarningShown = false;
        } else {
          showUpnpWarning(m.upnp_alert_lost({ tcp: tcp_port, udp: udp_port }), false);
        }
      }
      lastUpnpMapped = mapped;
      lastUpnpStoodDown = stoodDown;
    }));
    registered.push(await listen<{ message: string; transient?: boolean }>('network-error', (event) => {
      const message = typeof event.payload?.message === 'string' ? event.payload.message : '';
      if (!message) return;
      lastEventUpdate = Date.now();
      // Only a transient error may be auto-cleared by a later connect. The
      // others ("TCP port already in use", UDP bind failure, task panic)
      // describe conditions that outlive the bootstrap and must stay visible,
      // so a transient one never replaces them.
      const transient = event.payload?.transient === true;
      if (transient && !networkErrorIsTransient && get(networkError) !== null) return;
      networkErrorIsTransient = transient;
      networkError.set(translateError(message, message));
    }));
    // Fatal network errors come directly from the network-task supervisor
    // in `lib.rs` — the payload is a bare redacted string (not an object).
    // Surface them with maximum prominence: populate the persistent
    // `networkError` store so the KAD-page banner renders, AND push a
    // sticky toast so users on other pages notice. The previous version
    // of this store had no listener at all, so catastrophic start-up or
    // runtime failures (e.g. "port already in use", "permission denied")
    // reached the user as a silently-dead network layer.
    registered.push(await listen<string>('network-fatal-error', (event) => {
      lastEventUpdate = Date.now();
      showFatalNetworkError(event.payload);
    }));
    // Non-fatal warnings from network start-up / ongoing operation (e.g.
    // UDP port already in use → auto-rebound to a different port). These
    // changes are user-visible (forwarding rules, advertised port) so
    // popping a toast lets users correct their router / settings
    // instead of wondering why peer reachability is lower than expected.
    registered.push(await listen<{
      message: string;
      code?: string;
      configured?: number;
      bound?: number;
    }>('network-warning', (event) => {
      const { message: msg, code, configured, bound } = event.payload ?? {};
      if (code === 'udp_port_fallback' && typeof configured === 'number' && typeof bound === 'number') {
        showMutableNotice('udp_port_fallback', () =>
          addToast('warning', m.network_warning_udp_port_fallback({ configured, bound }), 6000),
        );
      } else if (msg) {
        toastWarning(translateError(msg, msg));
      }
    }));
    // Registered here, alongside `server-status-changed`, so the log survives
    // leaving the Servers tab: the page component is destroyed on every
    // navigation, and while it owned this listener the server's greeting was
    // both forgotten and, for anything that arrived while the user was
    // elsewhere, never recorded. So the listener has to outlive the view.
    registered.push(await listen<ServerLogLine>('server-log', (event) => {
      const line = event.payload;
      if (typeof line?.message === 'string') appendServerLog(line.message, line);
    }));
    // Someone viewed our shared files. Always logged, as eMule does. An answered
    // browse also toasts while Ember is on screen and raises a desktop
    // notification (its own switch) while it is not; a refusal showed the peer
    // nothing, so the log is enough.
    registered.push(await listen<unknown>('shares-browsed', (event) => {
      const notice = parseSharesBrowsed(event.payload, friendDisplayName);
      if (!notice) return;
      const line = sharesBrowsedLine(notice, describePeer(notice));
      appendServerLog(line);
      if (!notice.allowed) return;
      const now = Date.now();
      if (isAppVisible() && sharesBrowsedToastDue(lastSharesBrowsedToastAt, now)) {
        lastSharesBrowsedToastAt = now;
        toast(sharesBrowsedLine(notice, notice.name));
      }
      void notify('shares_browsed', m.notify_shares_browsed_title(), line);
    }));
    registered.push(await listen<{ status: ServerStatus }>('server-status-changed', (event) => {
      const status = narrowServerStatus(event.payload?.status);
      // `force`: the backend takes the server's capability flags from the login
      // handshake before it announces the connection, and re-announcing the
      // same status is how a reconnect to a different server arrives — so every
      // one of these is worth a re-read, not only the transitions.
      serverStatusEventSeq += 1;
      if (status) setServerStatus(status, true);
      // So is the HighID/LowID, which is the last server's until a poll brings
      // this one's: show none meanwhile, and let the next tick ask at once.
      networkStats.update((s) => (s.ed2k_low_id == null ? s : { ...s, ed2k_low_id: null }));
      statsPumpOnNextVisible = true;
    }));
    registered.push(await listen('server-auto-connect-failed', () => {
      toastWarning(m.toast_server_auto_connect_failed());
    }));
    registered.push(await listen('secident-key-unreadable', () => {
      toastError(m.secident_key_unreadable());
    }));
  } catch (e) {
    for (const u of registered) u();
    // Only relinquish the flag if this init still owns the store; a later init
    // may already have taken over after a cleanup, and clearing it then would
    // let a third init register a duplicate set of listeners.
    if (myEpoch === storeEpoch) initialized = false;
    throw e;
  }
  if (myEpoch !== storeEpoch) {
    // `cleanupNetworkStore` ran while we were still registering listeners
    // (dev HMR remount / rapid re-init — not normal navigation, since
    // `+layout.svelte` mounts this store once for the app's lifetime).
    // Unlisten everything we just registered instead of adopting orphaned
    // listeners into a store that's already been torn down.
    for (const u of registered) u();
    return;
  }
  unlisteners.push(...registered);

  try {
    // A network that failed at start-up said so before anything listened.
    // After the listener is live, so an error cannot fall between the two.
    const fatal = await getNetworkFatalErrors();
    if (myEpoch !== storeEpoch) return;
    for (const message of fatal) showFatalNetworkError(message);
  } catch {
    // Backend not ready yet; one raised from here on arrives as an event.
  }

  try {
    // Ask for the log the backend kept. Deliberately after the listener above
    // is live, so a line emitted while this is in flight is caught rather than
    // falling between the two; `hydrateServerLog` reconciles the overlap.
    //
    // Restores the history after a reload of the webview, which wipes the
    // store even though the backend and its server connection are untouched.
    const history = await getServerLog();
    if (myEpoch !== storeEpoch) return;
    hydrateServerLog(history);
  } catch {
    // The log is a courtesy; a page with no history is still a working page.
  }

  try {
    const seqAtStart = serverStatusEventSeq;
    const stats = await getNetworkStats();
    if (myEpoch !== storeEpoch) return;
    lastPollOkAt = Date.now();
    lastNetworkUpdate = lastPollOkAt;
    syncServerStatus(stats, seqAtStart);
    networkStats.update((current) => {
      const merged = withoutStaleServerFields({ ...stats }, current, seqAtStart);
      if (!merged.external_ip && current.external_ip) {
        merged.external_ip = current.external_ip;
      }
      merged.tcp_status = preferFirewallStatus(merged.tcp_status, current.tcp_status);
      merged.udp_status = preferFirewallStatus(merged.udp_status, current.udp_status);
      return withDerivedNetworkState(merged);
    });
  } catch {
    // Backend not ready yet
  }
}

export function cleanupNetworkStore() {
  storeEpoch++;
  for (const unlisten of unlisteners) unlisten();
  unlisteners = [];
  initialized = false;
  lastEventUpdate = 0;
  lastPollOkAt = 0;
  lastNetworkUpdate = 0;
  stopUpnpReachWatch();
  clearUpnpToast();
  lastUpnpMapped = null;
  lastUpnpStoodDown = false;
  upnpWarningShown = false;
  shownFatalErrors.clear();
  if (statsPollInterval !== null) {
    clearInterval(statsPollInterval);
    statsPollInterval = null;
    detachStatsVisibilityListener();
  }
  statsPollConsumers = 0;
  lastServerStatus = 'disconnected';
  serverStatus.set('disconnected');
  relatedSearchSupported.set(null);
  networkError.set(null);
  networkStats.set({
    connected_peers: 0, upload_speed: 0, download_speed: 0,
    total_uploaded: 0, total_downloaded: 0, status: 'disconnected',
    external_ip: '', firewalled: false, buddy_status: 'none',
    upnp_mapped: false, stores_acknowledged: 0, kad_users_estimate: 0,
    tcp_status: 'Unknown', udp_status: 'Unknown', nat_type: 'Unknown', ember_peers: 0,
    epx_sources_received: 0, stun_keepalive_active: false,
    public_udp_port: 0, public_tcp_port: 0, tcp_mapping_hold_ok: false,
    ember_dht_contacts: 0, ember_dht_verified_contacts: 0,
    stale: false, degraded: false,
    degraded_reason: undefined, last_update_at: 0, last_poll_ok_at: 0,
  } as NetworkStats);
}

let statsPollInterval: ReturnType<typeof setInterval> | null = null;
let statsPollConsumers = 0;
// Guard against overlapping polls: a slow `getNetworkStats()` (up to the 4 s
// race timeout) can still be running when the next 3 s tick fires. Without
// this, two requests run concurrently and the slower/older one can resolve
// last and clobber fresher stats.
let statsPollInFlight = false;

// Module-scope so both the consumer-ref teardown and `cleanupNetworkStore`
// can reliably detach it without keeping a dangling DOM listener. Set
// true by `visibilitychange` when the tab becomes visible; the next poll
// tick consumes it to pump one reconcile even if the event-freshness
// gate below would normally skip.
let statsPumpOnNextVisible = false;
let statsVisibilityListenerAttached = false;
function onStatsVisibilityChange() {
  if (typeof document !== 'undefined' && document.visibilityState === 'visible') {
    statsPumpOnNextVisible = true;
  }
}
function attachStatsVisibilityListener() {
  if (statsVisibilityListenerAttached || typeof document === 'undefined') return;
  document.addEventListener('visibilitychange', onStatsVisibilityChange);
  statsVisibilityListenerAttached = true;
}
function detachStatsVisibilityListener() {
  if (!statsVisibilityListenerAttached || typeof document === 'undefined') return;
  document.removeEventListener('visibilitychange', onStatsVisibilityChange);
  statsVisibilityListenerAttached = false;
  statsPumpOnNextVisible = false;
}

export function startStatsPoll() {
  statsPollConsumers += 1;
  if (statsPollInterval !== null) {
    return () => {
      statsPollConsumers = Math.max(0, statsPollConsumers - 1);
      if (statsPollConsumers === 0 && statsPollInterval !== null) {
        clearInterval(statsPollInterval);
        statsPollInterval = null;
        detachStatsVisibilityListener();
      }
    };
  }

  attachStatsVisibilityListener();

  statsPollInterval = setInterval(async () => {
    // Skip the IPC entirely when the window is hidden. The backend keeps
    // firing `network-status` / `firewall-status` events and those land in
    // the store regardless; the poll is only a reconciliation fallback for
    // when events are silent, and a hidden tab has no one watching the
    // sidebar dot or the status bar. Without this gate we did a full
    // `getNetworkStats()` round-trip + reactive re-broadcast every 3 s
    // while backgrounded, for no observable benefit.
    if (typeof document !== 'undefined' && document.visibilityState !== 'visible') {
      return;
    }
    if (!statsPumpOnNextVisible && Date.now() - lastEventUpdate < 5500) return;
    if (statsPollInFlight) return;
    statsPumpOnNextVisible = false;
    statsPollInFlight = true;
    const epoch = storeEpoch;
    const seqAtStart = serverStatusEventSeq;
    try {
      // The deadline lives here rather than in the API wrapper: at a 3 s
      // cadence a response older than one tick has nothing left to tell us,
      // which is far tighter than would be right for a one-off caller.
      const stats = await withTimeout(getNetworkStats(), 'get_network_stats', 4000);
      if (epoch !== storeEpoch) return;
      lastPollOkAt = Date.now();
      lastNetworkUpdate = lastPollOkAt;
      syncServerStatus(stats, seqAtStart);
      networkStats.update((current) => {
        const merged = withoutStaleServerFields({ ...stats }, current, seqAtStart);
        if (!merged.external_ip && current.external_ip) {
          merged.external_ip = current.external_ip;
        }
        if (current.firewalled && !merged.firewalled && merged.external_ip === '') {
          merged.firewalled = current.firewalled;
        }
        merged.tcp_status = preferFirewallStatus(merged.tcp_status, current.tcp_status);
        merged.udp_status = preferFirewallStatus(merged.udp_status, current.udp_status);
        return withDerivedNetworkState(merged);
      });
    } catch {
      if (epoch === storeEpoch) {
        networkStats.update((current) => withDerivedNetworkState(current));
      }
    } finally {
      statsPollInFlight = false;
    }
  }, 3000);

  return () => {
    statsPollConsumers = Math.max(0, statsPollConsumers - 1);
    if (statsPollConsumers === 0 && statsPollInterval !== null) {
      clearInterval(statsPollInterval);
      statsPollInterval = null;
      detachStatsVisibilityListener();
    }
  };
}
