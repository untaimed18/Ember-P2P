import { get, writable } from 'svelte/store';
import * as m from '$lib/paraglide/messages';
import { goto } from '$app/navigation';
import {
  downloadAndLoadIpfilter,
  getIpFilterStats,
  getIpFilterUpdateInfo,
  type IpFilterApplyResult,
} from '$lib/api/security';
import { getSettings } from '$lib/api/settings';
import { translateError } from '$lib/i18n';
import { appSettings, setAppSettings } from '$lib/stores/settings';
import { addActionToast, removeToast, toast, toastError, toastWarning } from '$lib/stores/toast';
import { formatNumber } from '$lib/utils';

/** How often the filter is looked at, and how many looks in a row must find it
 *  on with no list before that is a failed load rather than one under way: a
 *  list loads in seconds at startup, and these come to a minute, as in the
 *  connection doctor. */
const WATCH_MS = 30_000;
const LOOKS_TO_WARN = 3;

/** What loading a list did, in words. */
export function ipFilterApplyMessage(result: IpFilterApplyResult): string {
  const entries = formatNumber(result.entryCount);
  switch (result.outcome) {
    case 'applied':
      return m.security_ipfilter_applied({ entries });
    case 'failed':
      return m.security_ipfilter_live_reload_failed({ entries });
    default:
      return m.security_ipfilter_live_reload_deferred({ entries });
  }
}

export type IpFilterInstallKind = 'default' | 'file' | 'url';

/** The install under way, wherever it was started. There is one list, so one
 *  at a time. */
export const ipFilterInstalling = writable<IpFilterInstallKind | null>(null);

export type IpFilterInstallEnd = { result: IpFilterApplyResult } | { error: string };

let showOnPage: ((end: IpFilterInstallEnd) => void) | null = null;

/** Have the end of every install shown by the Security page while it is open,
 *  rather than as a toast. Returns the undo. */
export function showIpFilterInstallsWith(show: (end: IpFilterInstallEnd) => void): () => void {
  showOnPage = show;
  return () => {
    if (showOnPage === show) showOnPage = null;
  };
}

/** The user answered No to the question before the install. */
function wasDeclined(error: unknown): boolean {
  const raw = error instanceof Error ? error.message : String(error);
  return raw.includes('security_ipfilter_update_declined');
}

/** Run `install` and say how it ended, wherever the user is by then: a slow
 *  download used to end unheard once they had left the page. `install`
 *  resolves to null when they changed their mind. Resolves to whether a list
 *  was installed. */
export async function installIpFilter(
  kind: IpFilterInstallKind,
  install: () => Promise<IpFilterApplyResult | null>,
): Promise<boolean> {
  if (get(ipFilterInstalling)) return false;
  ipFilterInstalling.set(kind);
  let end: IpFilterInstallEnd;
  try {
    const result = await install();
    if (!result) return false;
    end = { result };
  } catch (e) {
    if (wasDeclined(e)) return false;
    end = { error: translateError(e, m.error_operation_failed()) };
  } finally {
    ipFilterInstalling.set(null);
  }
  if (showOnPage) {
    showOnPage(end);
  } else if ('error' in end) {
    toastError(end.error);
  } else {
    const say = { applied: toast, deferred: toastWarning, failed: toastError }[end.result.outcome];
    say(ipFilterApplyMessage(end.result));
  }
  if ('error' in end) return false;
  try {
    setAppSettings(await getSettings());
  } catch {
    // The Settings page reads them again when it opens.
  }
  return true;
}

/** Download the default list and load it, then say how that went: the fix for
 *  a filter that is on with no list, and so blocks every peer. Resolves once
 *  it is over, failed or not. */
export async function downloadDefaultIpFilter(): Promise<void> {
  try {
    if (!(await getIpFilterUpdateInfo()).fromDefault) {
      // It would take the place of a list the user chose, which the Security
      // page asks about first.
      await goto('/security');
      return;
    }
  } catch {
    // Not known: the list it replaces is kept in the data folder all the same.
  }
  await installIpFilter('default', downloadAndLoadIpfilter);
}

/** While the IP filter is on with no list in place, say so wherever the user
 *  is, with the fix one click away: failing closed, it blocks every peer, and
 *  otherwise only the Security page said why nothing connected. Dismissed, it
 *  stays away until the filter has been fixed and fails again. For the main
 *  window. Returns the stop. */
export function startIpFilterWatch(): () => void {
  let stopped = false;
  let inFlight = false;
  let looks = 0;
  let toastId: number | null = null;
  let dismissed = false;
  /** The notice's download is under way: it comes back, if it must, once
   *  that is over, not while a large list is still downloading. */
  let fixing = false;

  const hide = () => {
    if (toastId === null) return;
    const id = toastId;
    toastId = null;
    removeToast(id);
  };

  const show = () => {
    if (toastId !== null || dismissed || fixing) return;
    toastId = addActionToast(
      'warning',
      m.ipfilter_watch_blocking(),
      {
        label: m.security_download_ipfilter(),
        run: () => {
          toastId = null;
          fixing = true;
          void downloadDefaultIpFilter().finally(() => {
            fixing = false;
            void look();
          });
        },
      },
      () => {
        if (toastId === null) return;
        toastId = null;
        dismissed = true;
      },
      0,
    );
  };

  const isVisible = () => typeof document === 'undefined' || document.visibilityState === 'visible';

  async function look() {
    if (stopped || inFlight) return;
    // Skip IPC altogether when settings explicitly confirm the IP filter is off.
    if (get(appSettings)?.ip_filter_enabled === false) {
      looks = 0;
      hide();
      dismissed = false;
      return;
    }
    inFlight = true;
    let blocking: boolean;
    try {
      // In the order the ranges are kept, so the page asked for costs no sort.
      const stats = await getIpFilterStats({ sort: 'range', sortAsc: true, limit: 1 });
      blocking = stats.enabled && !stats.ranges_ready;
    } catch {
      // The network task is busy or starting: the next look asks again.
      return;
    } finally {
      inFlight = false;
    }
    if (stopped) return;
    looks = blocking ? looks + 1 : 0;
    if (looks >= LOOKS_TO_WARN) {
      show();
    } else if (!blocking) {
      hide();
      dismissed = false;
    }
  }

  const timer = setInterval(() => {
    if (isVisible()) void look();
  }, WATCH_MS);
  const onVisible = () => {
    if (isVisible()) void look();
  };
  if (typeof document !== 'undefined') {
    document.addEventListener('visibilitychange', onVisible);
  }
  void look();
  return () => {
    stopped = true;
    clearInterval(timer);
    if (typeof document !== 'undefined') {
      document.removeEventListener('visibilitychange', onVisible);
    }
    hide();
  };
}
