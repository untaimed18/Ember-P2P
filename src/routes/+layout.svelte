<script lang="ts">
  import '../app.css';
  import Sidebar from '$lib/components/Sidebar.svelte';
  import SplashScreen from '$lib/components/SplashScreen.svelte';
  import SetupWizard from '$lib/components/SetupWizard.svelte';
  import StatusBar from '$lib/components/StatusBar.svelte';
  import Toast from '$lib/components/Toast.svelte';
  import CloseAppDialog from '$lib/components/CloseAppDialog.svelte';
  import DeepLinkHandler from '$lib/components/DeepLinkHandler.svelte';
  import ChatDock from '$lib/components/ChatDock.svelte';
  import ErrorBoundary from '$lib/components/ErrorBoundary.svelte';
  import UpdateNotice from '$lib/components/UpdateNotice.svelte';
  import SilentUpdateCountdown from '$lib/components/SilentUpdateCountdown.svelte';
  import { initSilentUpdate, reportUpdateOutcome, silentUpdate } from '$lib/stores/silentUpdate';
  import FinishActionCountdown from '$lib/components/FinishActionCountdown.svelte';
  import { initFinishAction } from '$lib/stores/finishAction';
  import { startUserActivityReporting } from '$lib/userActivity';
  import { startClipboardWatch } from '$lib/clipboardWatch';
  import { startIpFilterWatch } from '$lib/ipFilterWatch';
  import { startNetworkBindWatch } from '$lib/networkBindWatch';
  import { notify, trackTabFocus } from '$lib/notifications';
  import { formatBytes, formatNumber, isAppFocused } from '$lib/utils';

  import { initNetworkStore, cleanupNetworkStore, startStatsPoll } from '$lib/stores/network';
  import { initTransferStore, cleanupTransferStore, startTransferPoll } from '$lib/stores/transfers';
  import { initSearchStore, cleanupSearchStore } from '$lib/stores/search';
  import { initFriendsStore, cleanupFriendsStore } from '$lib/stores/friends';
  import { initRoomDmStore, cleanupRoomDmStore } from '$lib/stores/roomDm';
  import { initFeedsStore, cleanupFeedsStore } from '$lib/stores/feeds';
  import { cleanupFeedLinks } from '$lib/feedLinks';
  import { chatDockOpen, closeDock, retainChatTabs } from '$lib/stores/chatTabs';
  import { initChannelsStore, cleanupChannelsStore, refreshChannels } from '$lib/stores/channels';
  import { CHANNELS_RECOVERED_EVENT } from '$lib/api/channels';
  import {
    appSettings, loadAppSettings, clearAppSettings, setAppSettings, syncToastAreasWithSettings,
  } from '$lib/stores/settings';
  import { initTheme, cleanupTheme } from '$lib/stores/theme';
  import { initInterfaceScale, cleanupInterfaceScale } from '$lib/stores/interfaceScale';
  import { applyDocumentLang, translateError } from '$lib/i18n';
  import { plural } from '$lib/plural';
  import * as m from '$lib/paraglide/messages';
  import {
    answerSilentUpdateOffer,
    getSettings,
    hideToTray,
    quitApp,
    setCloseBehavior,
    takePendingCloseRequest,
    takePendingEmberDefaultOnNotice,
    takePendingRecoveryNotices,
    takePendingRestoreFailedNotice,
    takePendingRestoreExpiredNotice,
    takePendingRestoreDownloadFolderNotice,
    takePendingRestoreCompletedFolderNotice,
    takePendingKnownMetNotice,
    SETTINGS_CHANGED_EVENT,
    QUIT_REQUESTED_EVENT,
    finishRequestedQuit,
    setPendingUndo,
  } from '$lib/api/settings';
  import { checkUpdateHandoff, loadLastBackgroundCheckResult } from '$lib/stores/updater';
  import { setTrayLabels } from '$lib/api/system';
  import {
    acknowledgeSecurityPolicyReset,
    getSecurityPolicyState,
  } from '$lib/api/security';
  import {
    addActionToast, addToast, addToastToldOnce, clearAllToasts, flushToastActions, onPendingUndoChange, reloadAfterToastActions,
    setToastMessage, toast as toastInfo, toastError, toastSuccess, toastWarning, toasts, toastsFor,
  } from '$lib/stores/toast';
  const channelToasts = toastsFor('channels');
  const libraryToasts = toastsFor('library');
  import { get } from 'svelte/store';
  import { backupReminderDue, noteBackupReminderShown } from '$lib/backupReminder';
  import { noteSupportPromptShown, supportPromptDue } from '$lib/supportPrompt';
  import SupportDialog from '$lib/components/SupportDialog.svelte';
  import { afterNavigate, goto } from '$app/navigation';
  import ConfirmDialog from '$lib/components/ConfirmDialog.svelte';
  import { getLibrarySaveFailing, confirmDroppedFolders, dismissDroppedFolders } from '$lib/api/sharing';
  import { takePendingDownloadOverflowNotice } from '$lib/api/transfers';
  import { getEmuleImportReport } from '$lib/api/emuleImport';
  import type { AppSettings } from '$lib/types';
  import { onMount } from 'svelte';
  import { page } from '$app/stores';
  import { fade, fly, scale } from 'svelte/transition';
  import { prefersReducedMotion } from 'svelte/motion';
  import { listen, type UnlistenFn } from '@tauri-apps/api/event';
  import { inertBackground, inertDuringOutro, trapTabKey } from '$lib/a11y';
  import ChatWindowShell from '$lib/components/ChatWindowShell.svelte';
  import { initChatPopoutMain } from '$lib/chatPopout';
  import { applyUpdateResume, initUpdateResume } from '$lib/updateResume';
  import { isChatWindow } from '$lib/windowRole';
  import { noteUiActivity, startStallDetector } from '$lib/uiStall';
  import { isServer } from '$lib/runtime';
  import { noteNewVersion } from '$lib/serverOverview';
  import { isAppleTouch, startLongPressMenus } from '$lib/runtime/web/longPress';
  import { eventsBlocked, eventsConnected, reloadForMissed, reloadWaiting } from '$lib/runtime/web/event';
  import ServerLogin from '$lib/components/ServerLogin.svelte';
  import ServerConfirm from '$lib/components/ServerConfirm.svelte';

  /** This document is the popped-out chat window, which draws the chat and
   *  nothing else of the shell. Fixed for the life of the document. */
  const chatWindow = isChatWindow();
  afterNavigate((nav) => noteUiActivity(`opened ${nav.to?.url.pathname.replace(/^\/+/, '') || 'home'}`));

  // Sync `<html lang>` to the active Paraglide locale on every
  // mount. Paraglide's strategy chain (localStorage →
  // preferredLanguage → baseLocale) has already resolved by the
  // time the layout renders, so this is just a one-shot DOM write.
  // Locale switches go through `setLocale()` which page-reloads,
  // re-running this on the fresh document.
  applyDocumentLang();

  let { children, data } = $props();
  /** emberd, and this browser is not signed in: the page is the login. */
  const serverLogin = $derived(isServer ? data?.serverLogin : undefined);
  /** emberd, and it did not answer whether this browser is signed in. */
  const serverUnreachable = $derived(isServer && data?.serverUnreachable === true);
  let initialized = $state(false);
  let initError = $state('');
  let splashVisible = $state(true);
  let splashExiting = $state(false);
  let showWizard = $state(false);
  let wizardSettings: AppSettings | null = $state(null);
  let showCloseDialog = $state(false);
  /// A dropped file's containing folder(s), awaiting an answer. `token` is all
  /// the backend accepts back — it holds the paths itself, because a dropped
  /// path is authorization only by virtue of the OS handing it to the native
  /// window, and routing it through here would throw that away.
  let dropPrompt = $state<{
    open: boolean;
    token: number;
    folders: string[];
    reason: 'files' | 'broad' | 'many';
  }>({
    open: false,
    token: 0,
    folders: [],
    reason: 'files',
  });
  /// The prompt says what is actually true of the drop. "Broad" is the one that
  /// matters: sharing a folder that contains your home directory hands out
  /// Documents, Desktop and Pictures at once, and it is the mistake a single
  /// careless drag from a file manager's sidebar makes easiest.
  let dropPromptMessage = $derived.by(() => {
    const folders = dropPrompt.folders;
    const summary = folders.slice(0, 3).join(', ') + (folders.length > 3 ? '…' : '');
    if (dropPrompt.reason === 'many') {
      return m.library_drop_many_confirm({ count: folders.length, summary });
    }
    if (dropPrompt.reason === 'broad') {
      return plural(folders.length, {
        one: () => m.library_drop_broad_confirm_one({ folder: folders[0] }),
        other: () => m.library_drop_broad_confirm_other({ count: folders.length, summary }),
      });
    }
    return plural(folders.length, {
      one: () => m.library_drop_parent_confirm_one({ folder: folders[0] }),
      few: () => m.library_drop_parent_confirm_few({ count: folders.length, summary }),
      other: () => m.library_drop_parent_confirm_other({ count: folders.length, summary }),
    });
  });
  /** What the reset takes away, a sentence each; null while none is needed. */
  let policyResetLoses = $state<string[] | null>(null);
  let policyResetBody = $state('');
  let policyResetPending = $state(false);
  let policyResetError = $state('');
  let policyResetOverlayEl: HTMLDivElement | undefined = $state(undefined);
  let policyResetDialogEl: HTMLDivElement | undefined = $state(undefined);
  let policyResetAckBtn: HTMLButtonElement | undefined = $state(undefined);

  async function acknowledgePolicyReset() {
    if (policyResetPending) return;
    policyResetPending = true;
    policyResetError = '';
    try {
      await acknowledgeSecurityPolicyReset();
      policyResetLoses = null;
    } catch (error) {
      policyResetError = translateError(error, m.layout_policy_reset_failed());
    } finally {
      policyResetPending = false;
    }
  }

  function handlePolicyResetKeydown(e: KeyboardEvent) {
    // Blocking gate: Escape must not dismiss. Tab stays inside the dialog.
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      return;
    }
    trapTabKey(e, policyResetDialogEl);
  }

  $effect(() => {
    if (!policyResetLoses || !policyResetOverlayEl) return;
    return inertBackground(policyResetOverlayEl);
  });

  $effect(() => {
    if (!policyResetLoses) return;
    // Cancelled on cleanup: without it, a reason that clears before the frame
    // runs still focuses a button that is on its way out of the tree.
    const frame = requestAnimationFrame(() => {
      policyResetAckBtn?.focus();
    });
    return () => cancelAnimationFrame(frame);
  });

  const BACKUP_REMINDER_DELAY_MS = 2 * 60 * 1000;

  /** See `$lib/backupReminder` for when this is due. */
  function showBackupReminderIfDue() {
    let due = false;
    try {
      due = backupReminderDue(localStorage, Date.now());
      if (due) noteBackupReminderShown(localStorage, Date.now());
    } catch {
      // Without storage there is no way to keep it from repeating every launch.
      return;
    }
    if (!due) return;
    addActionToast(
      'info',
      m.backup_reminder_message(),
      {
        label: m.backup_reminder_action(),
        run: () => void goto('/settings?section=backup').catch((e) => console.warn('Failed to open Backup:', e)),
      },
      () => {},
      20_000,
    );
  }

  /** After the backup reminder has had its turn. */
  const SUPPORT_PROMPT_DELAY_MS = 5 * 60 * 1000;
  const SUPPORT_PROMPT_CHECK_MS = 60 * 1000;
  let showSupport = $state(false);

  /** See `$lib/supportPrompt` for when this is due. Looked at every minute, as
   *  it waits for a moment it does not interrupt: in front of the user, with no
   *  other dialog open and nothing being typed. */
  function showSupportPromptIfDue() {
    if (showSupport || showWizard || !isAppFocused()) return;
    if (document.querySelector('[aria-modal="true"]')) return;
    const active = document.activeElement;
    if (active instanceof HTMLElement && (active.isContentEditable || active.matches('input, textarea, select'))) return;
    try {
      if (!supportPromptDue(localStorage, Date.now())) return;
      noteSupportPromptShown(localStorage, Date.now());
    } catch {
      // Without storage there is no way to keep it from repeating every launch.
      return;
    }
    showSupport = true;
  }

  /** After the startup notices, and before the backup reminder. */
  const SILENT_UPDATE_OFFER_DELAY_MS = 45 * 1000;

  /**
   * Silent updates once, to a profile from before they were on by default:
   * turning them on for it unasked would be an app that starts restarting
   * itself. Only where they can run, and only on screen; nothing is recorded
   * otherwise, so the offer waits for a launch where it can be seen.
   */
  let silentUpdateOfferOnVisible: (() => void) | null = null;
  function offerSilentUpdates(): number | undefined {
    const settings = get(appSettings);
    const status = get(silentUpdate);
    if (!settings || settings.silent_update_offered || !status?.supported) return undefined;
    if (settings.silent_update_enabled) {
      // Turned on already: there is nothing to offer.
      void answerSilentUpdateOffer(false).catch((e) => console.warn('Failed to record the silent-update offer:', e));
      return undefined;
    }
    if (document.visibilityState !== 'visible') {
      if (!silentUpdateOfferOnVisible) {
        const handler = () => {
          if (document.visibilityState !== 'visible') return;
          document.removeEventListener('visibilitychange', handler);
          silentUpdateOfferOnVisible = null;
          silentUpdateOfferTimer = offerSilentUpdates();
        };
        silentUpdateOfferOnVisible = handler;
        document.addEventListener('visibilitychange', handler);
      }
      return undefined;
    }
    addActionToast(
      'info',
      m.silent_update_offer_message(),
      {
        label: m.silent_update_offer_action(),
        run: () =>
          void answerSilentUpdateOffer(true)
            .then(() => toastSuccess(m.silent_update_offer_on()))
            .catch((e) => toastError(translateError(e, m.settings_save_failed()))),
      },
      () => answerSilentUpdateOffer(false).catch((e) => console.warn('Failed to record the silent-update offer:', e)),
      0,
    );
    return undefined;
  }
  let silentUpdateOfferTimer: number | undefined;

  async function onWizardComplete(updated: AppSettings) {
    setAppSettings(updated);
    showWizard = false;
    wizardSettings = null;
  }

  // Close-confirmation dialog handlers. The Tauri side has already called
  // `prevent_close()` by the time we hear the `close-requested` event, so
  // these handlers are responsible for telling the backend what to do
  // next: hide to tray, exit, or (cancel) leave the window visible.
  async function handleCloseToTray(remember: boolean) {
    if (remember) {
      try {
        await setCloseBehavior('tray');
        setAppSettings(await getSettings());
      } catch (e) {
        console.error('Failed to persist close-to-tray preference:', e);
        // "Remember my choice" silently not sticking means the user is asked
        // again next launch with no idea why.
        toastError(translateError(e, m.settings_save_failed()));
      }
    }
    try {
      await hideToTray();
    } catch (e) {
      console.error('Failed to hide window to tray:', e);
      toastError(translateError(e, m.error_operation_failed()));
    }
  }

  async function handleCloseExit(remember: boolean) {
    if (remember) {
      try {
        await setCloseBehavior('exit');
        setAppSettings(await getSettings());
      } catch (e) {
        console.error('Failed to persist exit-on-close preference:', e);
        toastError(translateError(e, m.settings_save_failed()));
      }
    }
    try {
      await quitApp();
    } catch (e) {
      console.error('Failed to quit Ember:', e);
      toastError(translateError(e, m.error_operation_failed()));
    }
  }

  function handleCloseCancel() {
    // Nothing to do — the window is already visible because the backend
    // called `prevent_close`. Closing the dialog is enough.
  }

  /**
   * Start every store; fail only on the ones the shell cannot run without.
   *
   * `Promise.all` made startup all-or-nothing. `initTransferStore` and
   * `initFriendsStore` rethrow when an `await listen(...)` registration fails,
   * and the `.catch` below then tears every store down behind the blocking
   * `initError` screen — so one transient failure registering a friend-presence
   * listener gated the whole app behind a manual retry. The non-essential
   * stores each fail closed (they unlisten what they registered and reset their
   * own `initialized` flag), so continuing leaves nothing half-wired, and
   * `allSettled` also means every listener a store *did* register is in its
   * `unlisteners` list before any `cleanup*` runs.
   *
   * Resolves with the reasons of the non-fatal failures so the caller can
   * surface them once it knows the shell is still mounted.
   */
  async function initStores(): Promise<unknown[]> {
    // Essential = what the app shell itself reads: the network store backs the
    // status bar and both polls, and the settings cache gates the wizard, the
    // close behavior and the update check below. The other four each back one
    // feature — and transfers keeps its own `list_transfers` poll — so they
    // degrade to a toast rather than a blank window.
    const stores: Array<{ init: () => Promise<void>; essential: boolean }> = [
      { init: initNetworkStore, essential: true },
      { init: initTransferStore, essential: false },
      { init: initSearchStore, essential: false },
      { init: initFriendsStore, essential: false },
      { init: initChannelsStore, essential: false },
      { init: initRoomDmStore, essential: false },
      { init: initFeedsStore, essential: false },
      { init: loadAppSettings, essential: true },
    ];
    const outcomes = await Promise.allSettled(stores.map((s) => s.init()));
    const degraded: unknown[] = [];
    const fatal: unknown[] = [];
    for (const [i, outcome] of outcomes.entries()) {
      if (outcome.status !== 'rejected') continue;
      // Log every failure before deciding, so an essential one doesn't hide
      // the rest from the devtools console.
      console.error('Store initialization failed:', outcome.reason);
      (stores[i].essential ? fatal : degraded).push(outcome.reason);
    }
    if (fatal.length > 0) throw fatal[0];
    try {
      // The friends store has just seeded the list; a second `get_friends`
      // here only raced it. Fetched only when that seed did not land.
      const { friendsList, friendsListLoaded, refreshFriendsList } = await import('$lib/stores/friends');
      const { get: getStore } = await import('svelte/store');
      const list = friendsListLoaded() ? getStore(friendsList) : await refreshFriendsList();
      if (list) retainChatTabs(list.map((f) => f.user_hash));
    } catch (e) {
      console.warn('friends: chat-tab reconcile failed', e);
    }
    return degraded;
  }

  // The `close-requested`, `config-corrupt-recovered`, and
  // `db-corrupt-recovered` listeners are registered inside onMount
  // (below) so they're torn down AND re-registered across remounts.
  // onMount runs before the splash floor (~400ms) lifts and before the
  // backend's (delayed) corrupt-config/db emit, so the
  // "active before the user can act" intent is preserved.
  onMount(() => {
    // The chat window's shell starts what it needs itself.
    if (chatWindow) return;
    initTheme();
    initInterfaceScale();
    if (serverLogin || serverUnreachable) {
      return () => {
        cleanupTheme();
        cleanupInterfaceScale();
      };
    }
    const stopStallDetector = startStallDetector();
    const stopToastAreaSync = syncToastAreasWithSettings();
    const splashStartedAt = performance.now();
    // The splash exists to mask the first paint, not to delay it. Once
    // the stores have initialized we want the app visible immediately;
    // the floor is only there to avoid a sub-frame flash when the init
    // races to completion.
    const minSplashMs = 400;
    const splashExitMs = 260;

    let stopPoll: (() => void) | null = null;
    let stopTransferPoll: (() => void) | null = null;
    let mounted = true;
    let revealTimer: number | undefined;
    let hideTimer: number | undefined;
    let handoffCheckTimer: number | undefined;
    let backupReminderTimer: number | undefined;
    let supportPromptTimer: number | undefined;
    let supportPromptCheck: number | undefined;
    let unlistenUpdateCheck: UnlistenFn | null = null;
    let unlistenUpdateResume: UnlistenFn | null = null;
    let unlistenSettingsChanged: UnlistenFn | null = null;
    let unlistenQuitRequested: UnlistenFn | null = null;
    let unlistenSilentUpdate: UnlistenFn | null = null;
    let unlistenFinishAction: UnlistenFn | null = null;
    // Idle detection, the clipboard, the tray, updates, the pop-out chat and
    // the close dialog are the desktop app's: emberd has none of them.
    const stopActivityReporting = isServer ? () => {} : startUserActivityReporting();
    let unlistenClose: UnlistenFn | null = null;
    let unlistenRecovered: UnlistenFn | null = null;
    let unlistenKnownMet: UnlistenFn | null = null;
    let unlistenPolicyReset: UnlistenFn | null = null;
    let unlistenFoldersAdded: UnlistenFn | null = null;
    let unlistenFoldersFailed: UnlistenFn | null = null;
    let unlistenScanFailed: UnlistenFn | null = null;
    let unlistenUnread: UnlistenFn | null = null;
    let unlistenKeptUnshared: UnlistenFn | null = null;
    let unlistenDropPending: UnlistenFn | null = null;
    let unlistenDropRejected: UnlistenFn | null = null;
    let unlistenLibrarySave: UnlistenFn | null = null;
    let unlistenDownloadFolder: UnlistenFn | null = null;
    let unlistenDiskSpace: UnlistenFn | null = null;
    const stopClipboardWatch = isServer ? () => {} : startClipboardWatch();
    const stopIpFilterWatch = startIpFilterWatch();
    const stopNetworkBindWatch = startNetworkBindWatch();
    let stopChatPopout: (() => void) | null = null;

    if (!isServer) {
      void initChatPopoutMain().then((stop) => {
        if (mounted) stopChatPopout = stop;
        else stop();
      });
    }

    // Last-resort floor for promise rejections nothing else caught. Every
    // `invoke()` rejects whenever its Rust command returns `Err`, so a call
    // that escapes its own handler used to fail completely silently — the
    // reason went to the WebView2 console, which no user ever opens, and the
    // action they triggered just appeared to do nothing.
    const onUnhandledRejection = (event: PromiseRejectionEvent) => {
      console.error('Unhandled promise rejection:', event.reason);
      if (!mounted) return;
      toastError(translateError(event.reason, m.error_operation_failed()));
    };
    window.addEventListener('unhandledrejection', onUnhandledRejection);

    // A reload runs no toast's expiry. Ember's own reloads send what Undo
    // holds back first (`reloadAfterToastActions`); for any other, start
    // sending it as the page goes, which is the best that can be done then.
    const onPageHide = () => { void flushToastActions(); };
    window.addEventListener('pagehide', onPageHide);
    const stopTabFocus = isServer ? trackTabFocus() : undefined;

    // Register before consuming the native latch. A close can be prevented by
    // Tauri before this async registration resolves; the backend records that
    // request so it is still surfaced exactly once after the listener is live.
    if (!isServer) void (async () => {
      try {
        const fn = await listen('close-requested', () => {
          if (!mounted) return;
          showCloseDialog = true;
          // Clear the backend latch for a live event too, preventing a later
          // remount from reopening a dialog the user already dismissed.
          void takePendingCloseRequest().catch((e) =>
            console.error('Failed to consume close-request latch:', e),
          );
        });
        if (!mounted) {
          fn();
          return;
        }
        unlistenClose = fn;
        if (await takePendingCloseRequest()) showCloseDialog = true;
      } catch (e) {
        console.error('Failed to register close-requested listener:', e);
      }
    })();

    // Damaged settings were reset, or a damaged database replaced, at startup.
    // Sticky: emberd may have done it weeks before anyone opens the page.
    takePendingRecoveryNotices()
      .then(({ config_backup, database_backup }) => {
        if (!mounted) return;
        if (config_backup) addToastToldOnce('warning', m.layout_config_corrupt_backup({ path: config_backup }));
        if (database_backup) addToastToldOnce('warning', m.layout_db_corrupt_backup({ path: database_backup }));
      })
      .catch((e) => console.error('Failed to consume the recovery notices:', e));
    if (isServer) void noteNewVersion(() => mounted);
    const stopLongPress = isServer && isAppleTouch(navigator) ? startLongPressMenus() : () => {};
    // Connected again while something was open or typed: the reload for what
    // was missed waits for it, or for this button.
    const offerReload = () => {
      const run = () => {
        // Down again meanwhile: the browser's error page would take the place
        // of what the reload was put off for.
        if (get(eventsConnected)) reloadForMissed();
        else offerReload();
      };
      addActionToast('info', m.server_reload_waiting(), { label: m.server_reload_now(), run }, () => {}, 0);
    };
    const stopReloadNotice = reloadWaiting.subscribe((waiting) => {
      if (waiting) offerReload();
    });

    // Rooms this identity owns, found on the network again after a restore
    // or from Settings, and put back on this device.
    listen<{ count: number }>(CHANNELS_RECOVERED_EVENT, (event) => {
      const count = event.payload?.count ?? 0;
      if (count <= 0) return;
      channelToasts.toastSuccess(
        plural(count, {
          one: () => m.layout_channels_recovered_one({ count: formatNumber(count) }),
          oneShowsCount: true,
          other: () => m.layout_channels_recovered_other({ count: formatNumber(count) }),
        }),
      );
      refreshChannels().catch(() => {});
    })
      .then((fn) => { if (mounted) unlistenRecovered = fn; else fn(); })
      .catch((e) => console.error('Failed to register channels-recovered listener:', e));

    // known.met could not be read: nothing is published and only friends are
    // uploaded to this session, which used to show nowhere but the log.
    // Pulled from a backend latch, with the event only a wake-up: it is emitted
    // once, and a webview still starting or reloading then would miss it.
    const showKnownMetNotice = () => {
      if (!mounted) return;
      takePendingKnownMetNotice()
        .then((notice) => {
          if (mounted && notice) {
            const says = notice.reset ? m.layout_known_met_reset() : m.layout_known_met_unreadable();
            // On a server the first page to open may be days later, and not
            // looked at within seconds.
            if (isServer) addToastToldOnce('warning', says);
            else toastWarning(says);
          }
        })
        .catch((e) => console.error('Failed to consume the known-met latch:', e));
    };
    listen('known-met-unreadable', showKnownMetNotice)
      .then((fn) => { if (mounted) unlistenKnownMet = fn; else fn(); })
      .catch((e) => console.error('Failed to register known-met listener:', e))
      .finally(showKnownMetNotice);

    // An eMule import staged before this launch was applied during startup.
    // Marked seen as it is read, so the notice shows once; the full report
    // stays in Settings → Backup & import.
    getEmuleImportReport(true)
      .then((report) => {
        if (!mounted || !report || report.seen) return;
        if (report.items.every((item) => item.ok)) toastSuccess(m.emule_import_toast_done());
        else toastWarning(m.emule_import_toast_problems());
      })
      .catch((e) => console.error('Failed to read the eMule import report:', e));

    // The upgrade turned the Ember overlay on for a profile that had it off.
    // There is no stored difference between "off because that was the default"
    // and "off because the user chose it", so say so rather than assume.
    //
    // Pulled from a backend latch rather than pushed as an event: the
    // migration is written to disk during setup and never runs again, so an
    // event fired before this webview finished starting would take the only
    // notice with it. Sticky, because it is a consent notice about joining a
    // network — the default six seconds is not long enough to read it.
    takePendingEmberDefaultOnNotice()
      .then((pending) => {
        if (mounted && pending) addToastToldOnce('warning', m.layout_ember_default_on());
      })
      .catch((e) => console.error('Failed to consume the ember-default-on latch:', e));

    takePendingRestoreFailedNotice()
      .then((pending) => {
        if (mounted && pending) addToastToldOnce('warning', m.layout_restore_failed());
      })
      .catch((e) => console.error('Failed to consume the restore-failed latch:', e));

    // Sticky: the user restarted expecting a restore, and the staging it lived
    // in is already gone, so this is the only place they learn it did not land.
    takePendingRestoreExpiredNotice()
      .then((expired) => {
        if (mounted && expired) addToastToldOnce('warning', m.layout_restore_expired());
      })
      .catch((e) => console.error('Failed to consume the restore-expired latch:', e));

    // Sticky: downloads now land somewhere the user did not choose.
    takePendingRestoreDownloadFolderNotice()
      .then((path) => {
        if (mounted && path) addToastToldOnce('warning', m.layout_restore_download_folder_replaced({ path }));
      })
      .catch((e) => console.error('Failed to consume the restore download-folder latch:', e));
    takePendingRestoreCompletedFolderNotice()
      .then((path) => {
        if (mounted && path) addToastToldOnce('warning', m.layout_restore_completed_folder_cleared({ path }));
      })
      .catch((e) => console.error('Failed to consume the restore finished-folder latch:', e));

    // Any window can emit an app event, the popped-out chat included, so a
    // listener whose event the backend alone should send asks the backend for
    // the state rather than trusting the payload.
    const readPolicyState = () => {
      void getSecurityPolicyState()
        .then((status) => {
          if (mounted && status.resetRequired) {
            policyResetBody = status.scope.databaseReplaced
              ? m.layout_policy_reset_body_replaced()
              : m.layout_policy_reset_body();
            policyResetLoses = [
              ...(status.scope.resetBans && !status.scope.databaseReplaced
                ? [m.layout_policy_reset_loses_bans()]
                : []),
              ...(status.scope.resetReputation ? [m.layout_policy_reset_loses_ratings()] : []),
            ];
          }
        })
        .catch((e) => console.error('Failed to read security-policy state:', e));
    };
    listen('security-policy-reset-required', () => {
      if (mounted) readPolicyState();
    })
      .then((fn) => { if (mounted) unlistenPolicyReset = fn; else fn(); })
      .catch((e) => console.error('Failed to register security-policy listener:', e));

    // Drag-drop sharing is handled by the backend from the OS event on the
    // window, so it fires wherever the user happens to be. Its acknowledgement
    // and its one question therefore belong here rather than on the Library
    // page: registered there, dropping a folder from any other page shared it
    // with no confirmation shown, and dropping a *file* asked nothing and so
    // did nothing at all.
    listen<{ count?: number }>('shared-folders-added', (event) => {
      if (!mounted) return;
      const count = event.payload?.count ?? 0;
      if (count <= 0) return;
      libraryToasts.toastSuccess(
        plural(count, {
          one: () => m.library_folders_shared_one({ count: formatNumber(count) }),
          oneShowsCount: true,
          other: () => m.library_folders_shared_other({ count: formatNumber(count) }),
        }),
      );
    })
      .then((fn) => { if (mounted) unlistenFoldersAdded = fn; else fn(); })
      .catch((e) => console.error('Failed to register shared-folders-added listener:', e));

    // A drop that shared nothing has to say so: it is indistinguishable from a
    // drop the app never received otherwise, and the gesture is the feature.
    listen<{ count?: number }>('shared-folders-add-failed', (event) => {
      if (!mounted) return;
      const count = event.payload?.count ?? 0;
      if (count <= 0) return;
      toastWarning(
        plural(count, {
          one: () => m.library_folders_share_failed_one({ count: formatNumber(count) }),
          oneShowsCount: true,
          other: () => m.library_folders_share_failed_other({ count: formatNumber(count) }),
        }),
      );
    })
      .then((fn) => { if (mounted) unlistenFoldersFailed = fn; else fn(); })
      .catch((e) => console.error('Failed to register shared-folders-add-failed listener:', e));

    // A folder scan that failed outright used to be logged and nothing else, so
    // the Library just looked idle with files missing.
    listen<{ folder?: string | null }>('shared-folder-scan-failed', (event) => {
      if (!mounted) return;
      const folder = event.payload?.folder;
      toastWarning(folder ? m.library_scan_failed_folder({ folder }) : m.library_scan_failed());
    })
      .then((fn) => { if (mounted) unlistenScanFailed = fn; else fn(); })
      .catch((e) => console.error('Failed to register shared-folder-scan-failed listener:', e));

    // Files on a drive that went away while they were hashed, or that another
    // program holds. They left the Library without a word before.
    listen<{ count: number; retry: boolean }>('shared-files-unread', (event) => {
      if (!mounted || !event.payload?.count) return;
      const count = formatNumber(event.payload.count);
      toastWarning(
        event.payload.retry ? m.library_files_unread_retry({ count }) : m.library_files_unread({ count }),
      );
    })
      .then((fn) => { if (mounted) unlistenUnread = fn; else fn(); })
      .catch((e) => console.error('Failed to register shared-files-unread listener:', e));

    // A folder shared again keeps the files the user once unshared one by one.
    listen<{ folder: string; count: number }>('shared-folder-kept-unshared', (event) => {
      if (!mounted || !event.payload?.count) return;
      const { folder, count } = event.payload;
      toastInfo(m.library_kept_unshared({ folder, count: formatNumber(count) }));
    })
      .then((fn) => { if (mounted) unlistenKeptUnshared = fn; else fn(); })
      .catch((e) => console.error('Failed to register shared-folder-kept-unshared listener:', e));

    // Automatic update checks run in the backend at every launch and hourly
    // for as long as Ember stays open (release builds only); they have no
    // setting. Their results are applied exactly as a silent check's would
    // be, and surface non-blockingly via <UpdateNotice />.
    if (!isServer) {
      listen('ember:updater-check-result', () => {
        if (mounted) void loadLastBackgroundCheckResult();
      })
        .then((fn) => {
          if (!mounted) {
            fn();
            return;
          }
          unlistenUpdateCheck = fn;
          void loadLastBackgroundCheckResult();
        })
        .catch((e) => console.error('Failed to register updater-check-result listener:', e));

      // The tray menu and the message Windows shows at sign-out are the
      // backend's, which cannot know the language.
      void setTrayLabels({
        show: m.tray_show(),
        quit: m.tray_quit(),
        cancelUpdate: m.tray_cancel_update({ time: '{time}' }),
        pauseAll: m.tray_pause_all(),
        resumeAll: m.tray_resume_all(),
        altSpeed: m.tray_alt_speed(),
        cancelExit: m.tray_cancel_exit(),
        cancelSleep: m.tray_cancel_sleep(),
        savingReason: m.session_end_saving(),
      }).catch((e) => console.error('Failed to set the tray labels:', e));
    }

    // The tray and the status bar save speed limits without the Settings page.
    // Fetched rather than taken from the event: a forged one with a huge
    // `settings_revision` would pin itself over every genuine update.
    listen(SETTINGS_CHANGED_EVENT, () => {
      if (mounted) void loadAppSettings();
    })
      .then((fn) => { if (mounted) unlistenSettingsChanged = fn; else fn(); })
      .catch((e) => console.error('Failed to register settings-changed listener:', e));

    // A cancel or removal behind an Undo toast reaches the backend only when
    // the toast goes, so an exit started from the tray asks for it first.
    onPendingUndoChange((pending) => {
      void setPendingUndo(pending).catch((e) => console.warn('Failed to report pending Undo actions:', e));
    });
    listen(QUIT_REQUESTED_EVENT, () => {
      if (!mounted) return;
      void finishRequestedQuit().catch((e) => console.error('Failed to quit Ember:', e));
    })
      .then((fn) => { if (mounted) unlistenQuitRequested = fn; else fn(); })
      .catch((e) => console.error('Failed to register quit-requested listener:', e));

    if (!isServer) {
      // An update restart asks for the page and search tabs just before it
      // shuts Ember down, so the launch after it can put them back.
      initUpdateResume()
        .then((fn) => { if (mounted) unlistenUpdateResume = fn; else fn(); })
        .catch((e) => console.error('Failed to register update-resume listener:', e));

      // Silent updates: the countdown dialog, the desktop warning and the
      // Settings card all read this.
      initSilentUpdate()
        .then((fn) => { if (mounted) unlistenSilentUpdate = fn; else fn(); })
        .catch((e) => console.error('Failed to register silent-update listener:', e));

      initFinishAction()
        .then((fn) => { if (mounted) unlistenFinishAction = fn; else fn(); })
        .catch((e) => console.error('Failed to register finish-action listener:', e));
    }

    // Downloads re-queue on their own once the folder is fixed, so without this
    // the only sign of a folder Ember cannot write is rows that never start.
    // Both of these stop downloads, so they stay until dismissed rather than
    // vanishing while the user is looking elsewhere.
    listen('download-folder-unavailable', () => {
      if (!mounted) return;
      addToast('warning', m.layout_download_folder_unavailable(), 0);
    })
      .then((fn) => { if (mounted) unlistenDownloadFolder = fn; else fn(); })
      .catch((e) => console.error('Failed to register download-folder-unavailable listener:', e));

    // One notice per drive: a repeat rewords the one still up with the latest
    // free space rather than stacking another.
    const diskSpaceToasts = new Map<string, number>();
    listen<{ path?: string; freeBytes?: number }>('disk-space-low', (event) => {
      if (!mounted) return;
      const path = event.payload?.path ?? '';
      const free = formatBytes(event.payload?.freeBytes ?? 0);
      const message = m.layout_disk_space_low({ free, path });
      const shown = diskSpaceToasts.get(path);
      if (shown !== undefined && get(toasts).some((t) => t.id === shown)) {
        setToastMessage(shown, message);
      } else {
        diskSpaceToasts.set(path, addToast('warning', message, 0));
      }
      void notify('disk_space', m.layout_disk_space_low_title(), message);
    })
      .then((fn) => { if (mounted) unlistenDiskSpace = fn; else fn(); })
      .catch((e) => console.error('Failed to register disk-space-low listener:', e));

    listen<{ token?: number; folders?: string[]; reason?: string }>(
      'shared-folder-drop-pending',
      (event) => {
        if (!mounted) return;
        const token = event.payload?.token;
        const folders = event.payload?.folders ?? [];
        if (typeof token !== 'number' || folders.length === 0) return;
        const raw = event.payload?.reason;
        // Unknown reasons fall back to the narrowest wording rather than the
        // scariest, so a future backend value cannot mislabel an ordinary drop.
        const reason = raw === 'broad' || raw === 'many' ? raw : 'files';
        dropPrompt = { open: true, token, folders, reason };
      },
    )
      .then((fn) => { if (mounted) unlistenDropPending = fn; else fn(); })
      .catch((e) => console.error('Failed to register drop-pending listener:', e));

    listen<{ reason?: string; limit?: number; folder?: string }>('shared-folder-drop-rejected', (event) => {
      if (!mounted) return;
      const reason = event.payload?.reason;
      toastWarning(
        reason === 'too_many'
          ? m.library_drop_too_many({ limit: event.payload?.limit ?? 0 })
          : reason === 'own_data'
            ? m.library_drop_own_data({ folder: event.payload?.folder ?? '' })
            : m.library_drop_nothing(),
      );
    })
      .then((fn) => { if (mounted) unlistenDropRejected = fn; else fn(); })
      .catch((e) => console.error('Failed to register drop-rejected listener:', e));

    let librarySaveToast: number | undefined;
    const reportLibrarySave = () => {
      if (!mounted) return;
      if (librarySaveToast !== undefined && get(toasts).some((t) => t.id === librarySaveToast)) return;
      librarySaveToast = addToast('error', m.library_save_failing(), 0);
    };
    listen('library-save-failing', reportLibrarySave)
      .then((fn) => { if (mounted) unlistenLibrarySave = fn; else fn(); })
      .catch((e) => console.error('Failed to register library-save-failing listener:', e));
    void getLibrarySaveFailing()
      .then((failing) => { if (failing) reportLibrarySave(); })
      .catch(() => {});

    readPolicyState();

    const revealApp = () => {
      if (!mounted || !splashVisible) return;
      splashExiting = true;
      hideTimer = window.setTimeout(() => {
        if (!mounted) return;
        splashVisible = false;
      }, splashExitMs);
    };

    const releaseSplashWhenReady = () => {
      const elapsed = performance.now() - splashStartedAt;
      const waitMs = Math.max(0, minSplashMs - elapsed);
      revealTimer = window.setTimeout(revealApp, waitMs);
    };

    initStores()
      .then(async (degraded) => {
        if (mounted) {
          stopPoll = startStatsPoll();
          stopTransferPoll = startTransferPoll();
          initialized = true;
          // A store that couldn't register its listeners keeps its feature
          // degraded until the next launch, so say so — non-blockingly, since
          // the rest of the app is usable. `layout_init_failed` is reused
          // deliberately: its "restart the app" advice is the remedy here too.
          if (degraded.length > 0) {
            toastError(translateError(degraded[0], m.layout_init_failed()));
          }
          // Only consume once we know the shell is still alive. The backend
          // command acknowledges+returns the count atomically — there is no
          // peek — so always surface the toast after a successful take. Not
          // awaited: the splash waits on the settings below, not on this.
          if (mounted) {
            void takePendingDownloadOverflowNotice()
              .then((migrated) => {
                if (migrated > 0) {
                  toastWarning(
                    plural(migrated, {
                      one: () => m.layout_download_overflow_notice_one({ count: formatNumber(migrated) }),
                      oneShowsCount: true,
                      few: () => m.layout_download_overflow_notice_few({ count: formatNumber(migrated) }),
                      other: () => m.layout_download_overflow_notice_other({ count: formatNumber(migrated) }),
                    }),
                  );
                }
              })
              .catch((e) => {
                console.error('Failed to read pending-download migration notice:', e);
              });
          }

          // Fetch settings with bounded exponential-backoff retries.
          //
          // Previously a single retry-and-skip landed users in the
          // main app whenever `getSettings()` lost two IPC races in a
          // row: `setup_complete` stayed false on disk, yet no wizard
          // ever rendered and nothing surfaced the failure — the user
          // saw a fully default app (empty nickname, no shared
          // folders, no download folder) with no indication that
          // setup was supposed to run, and the same dice-roll could
          // repeat on every launch.
          //
          // Policy now: retry up to 5 times with short backoff. If
          // we still can't load settings, treat it as a fatal init
          // error (the existing .init-error branch below already
          // renders a blocking Retry button that reloads the window).
          // Never drop into `children()` with `setup_complete === false`
          // and no wizard shown.
          const retryDelaysMs = [150, 300, 600, 1200];
          let settings: AppSettings | null = null;
          let settingsError: unknown = null;
          for (let attempt = 0; attempt <= retryDelaysMs.length; attempt++) {
            if (!mounted) return;
            try {
              settings = await getSettings();
              break;
            } catch (e) {
              settingsError = e;
              if (attempt === retryDelaysMs.length) break;
              console.warn(
                `Settings fetch attempt ${attempt + 1} failed, retrying in ${retryDelaysMs[attempt]}ms...`,
                e,
              );
              await new Promise((r) => setTimeout(r, retryDelaysMs[attempt]));
            }
          }
          if (!mounted) return;

          if (settings) {
            setAppSettings(settings);
            if (!settings.setup_complete) {
              wizardSettings = settings;
              showWizard = true;
            } else {
              // A couple of minutes in, once startup notices have had their
              // turn: a reminder competing with them is one more thing to close.
              backupReminderTimer = window.setTimeout(showBackupReminderIfDue, BACKUP_REMINDER_DELAY_MS);
              supportPromptTimer = window.setTimeout(() => {
                showSupportPromptIfDue();
                supportPromptCheck = window.setInterval(showSupportPromptIfDue, SUPPORT_PROMPT_CHECK_MS);
              }, SUPPORT_PROMPT_DELAY_MS);
              if (!isServer && !chatWindow) {
                silentUpdateOfferTimer = window.setTimeout(() => {
                  silentUpdateOfferTimer = offerSilentUpdates();
                }, SILENT_UPDATE_OFFER_DELAY_MS);
              }
            }
          } else {
            console.error('Persistent settings fetch failure; blocking main app entry', settingsError);
            // A rejected Tauri command hands back a bare string, not an Error,
            // so the detail has to come through `translateError` — it also
            // decodes a `coded()` envelope, which would otherwise reach this
            // blocking screen as raw JSON. An empty result means there was no
            // usable text at all, which is what the generic message is for.
            const detail = translateError(settingsError, '');
            initError = detail
              ? m.layout_settings_load_error_detail({ detail })
              : m.layout_settings_load_error();
          }

          releaseSplashWhenReady();

          // Coming back from an update restart: the page and search tabs the
          // session had, and — for a silent update — whether it landed.
          // Nothing to do on an ordinary launch.
          if (!isServer) {
            void applyUpdateResume();
            void reportUpdateOutcome();
          }

          // Did the last install actually happen? A
          // hand-off to the installer ends this process, so if the installer
          // never ran there was nobody left to say so and the user just saw
          // Ember close. This is the first opportunity to tell them. It
          // reports on something they already asked for, and it resolves to
          // nothing in the normal case where the update landed. Two things in
          // the store stop the backend's first automatic check from
          // overwriting the result, because ordering the two cannot: an
          // in-flight guard that holds a result arriving while this call runs,
          // and `takeStagedSnapshot`, for every check after that.
          if (!import.meta.env.DEV && !isServer) {
            handoffCheckTimer = window.setTimeout(() => {
              if (mounted) void checkUpdateHandoff();
            }, 1500);
          }
        } else {
          cleanupNetworkStore();
          cleanupTransferStore();
          cleanupSearchStore();
          cleanupFriendsStore();
          cleanupChannelsStore();
          cleanupRoomDmStore();
          cleanupFeedsStore();
        }
      })
      .catch((e) => {
        cleanupNetworkStore();
        cleanupTransferStore();
        cleanupSearchStore();
        cleanupFriendsStore();
        cleanupChannelsStore();
        cleanupRoomDmStore();
        cleanupFeedsStore();
        initError = translateError(e, m.layout_init_failed());
        initialized = true;
        releaseSplashWhenReady();
      });

    return () => {
      mounted = false;
      window.removeEventListener('unhandledrejection', onUnhandledRejection);
      window.removeEventListener('pagehide', onPageHide);
      stopTabFocus?.();
      if (revealTimer !== undefined) window.clearTimeout(revealTimer);
      if (hideTimer !== undefined) window.clearTimeout(hideTimer);
      if (handoffCheckTimer !== undefined) window.clearTimeout(handoffCheckTimer);
      if (backupReminderTimer !== undefined) window.clearTimeout(backupReminderTimer);
      if (supportPromptTimer !== undefined) window.clearTimeout(supportPromptTimer);
      if (supportPromptCheck !== undefined) window.clearInterval(supportPromptCheck);
      if (silentUpdateOfferTimer !== undefined) window.clearTimeout(silentUpdateOfferTimer);
      if (silentUpdateOfferOnVisible) {
        document.removeEventListener('visibilitychange', silentUpdateOfferOnVisible);
        silentUpdateOfferOnVisible = null;
      }
      if (unlistenUpdateCheck) unlistenUpdateCheck();
      if (unlistenUpdateResume) unlistenUpdateResume();
      if (unlistenSettingsChanged) unlistenSettingsChanged();
      if (unlistenQuitRequested) unlistenQuitRequested();
      // The pending-Undo listener stays: `clearAllToasts` below starts the
      // commits it has to report the end of. The next mount replaces it.
      if (unlistenSilentUpdate) unlistenSilentUpdate();
      if (unlistenFinishAction) unlistenFinishAction();
      stopActivityReporting();
      stopReloadNotice();
      stopLongPress();
      if (stopPoll) stopPoll();
      if (stopTransferPoll) stopTransferPoll();
      stopStallDetector();
      cleanupTheme();
      cleanupInterfaceScale();
      cleanupNetworkStore();
      cleanupTransferStore();
      cleanupSearchStore();
      cleanupFriendsStore();
      cleanupChannelsStore();
      cleanupRoomDmStore();
      cleanupFeedsStore();
      cleanupFeedLinks();
      clearAllToasts();
      clearAppSettings();
      stopToastAreaSync();
      if (unlistenClose) unlistenClose();
      if (unlistenRecovered) unlistenRecovered();
      if (unlistenKnownMet) unlistenKnownMet();
      if (unlistenPolicyReset) unlistenPolicyReset();
      if (unlistenFoldersAdded) unlistenFoldersAdded();
      if (unlistenFoldersFailed) unlistenFoldersFailed();
      if (unlistenScanFailed) unlistenScanFailed();
      if (unlistenUnread) unlistenUnread();
      if (unlistenKeptUnshared) unlistenKeptUnshared();
      if (unlistenDropPending) unlistenDropPending();
      if (unlistenDropRejected) unlistenDropRejected();
      if (unlistenLibrarySave) unlistenLibrarySave();
      if (unlistenDownloadFolder) unlistenDownloadFolder();
      if (unlistenDiskSpace) unlistenDiskSpace();
      stopClipboardWatch();
      stopIpFilterWatch();
      stopNetworkBindWatch();
      stopChatPopout?.();
    };
  });
</script>

{#if serverLogin}
<ServerLogin session={serverLogin} />
{:else if serverUnreachable}
<div class="init-error server-unreachable" role="alert">
  <p>{m.web_runtime_unreachable()}</p>
  <button onclick={() => location.reload()}>{m.layout_retry()}</button>
</div>
{:else if chatWindow}
<ErrorBoundary variant="window" title={m.chat_dock_render_error()}>
  <ChatWindowShell />
</ErrorBoundary>
{:else}
<a href="#main-content" class="skip-to-content">{m.layout_skip_to_content()}</a>
{#if splashVisible}
  <SplashScreen exiting={splashExiting} />
{/if}
{#if showWizard && wizardSettings}
  <SetupWizard
    settings={wizardSettings}
    oncomplete={onWizardComplete}
    closeDialogOpen={showCloseDialog}
  />
{/if}
<div class="app-shell">
  <!--
    Sidebar renders its own <nav aria-label="Primary"> landmark. An
    extra outer <nav> here used to double-announce the navigation
    region to screen readers ("Main navigation" then "Primary") and
    required `nav { display: contents }` to avoid breaking the flex
    layout. Mounting Sidebar directly is simpler and a11y-correct.
  -->
  <Sidebar />
  <div class="main-area">
    <main id="main-content" class="page-container">
      {#if !initialized}
        <div class="init-loading">
          <div class="spinner lg"></div>
          <p>{m.layout_starting()}</p>
        </div>
      {:else if initError}
        <div class="init-error">
          <p>{initError}</p>
          <button onclick={() => reloadAfterToastActions()}>{m.layout_retry()}</button>
        </div>
      {:else}
        <!--
          Subtle route transition: a short fade + small rise on each path
          change ties navigation together. Keyed on pathname (not full URL)
          so query-param changes (search tabs, filters) don't re-animate.
          The wrapper mirrors `.page-container`'s flex-column/overflow so the
          pages' `flex: 1` height chain is preserved. Svelte runs this through
          the Web Animations API, which the reduced-motion rule in app.css
          does not reach, so it checks the preference itself.
        -->
        {#key $page.url.pathname}
          <div class="route-view" in:fly={{ y: 8, duration: prefersReducedMotion.current ? 0 : 160 }}>
            <ErrorBoundary title={m.layout_render_error_title()} body={m.layout_render_error_body()}>
              {@render children()}
            </ErrorBoundary>
          </div>
        {/key}
      {/if}
    </main>
    <StatusBar />
  </div>
  {#if initialized && !initError && !showWizard && !isServer}
    <!-- Non-blocking auto-update banner, driven by the shared updater store. -->
    <UpdateNotice />
    <SilentUpdateCountdown />
    <FinishActionCountdown />
    <!-- Headless: routes OS-delivered ed2k:// links and .emulecollection
    files into the app once the shell is ready (settings loaded, no wizard). -->
    <DeepLinkHandler />
  {/if}
  <!--
    Multi-conversation chat dock. Mounted at the app shell so chats
    persist across route changes — the user can answer a message from
    /transfers or /library without losing their place. Internally
    keyed off the `chatTabs` store, so opening a chat from any page
    just calls `chatTabs.openChat(hash, name)`.
  -->
  <ErrorBoundary
    variant="panel"
    title={m.chat_dock_render_error()}
    onclose={closeDock}
    active={$chatDockOpen}
  >
    <ChatDock />
  </ErrorBoundary>
</div>

<!-- Outside `.app-shell` so `CloseAppDialog`'s inert walk, which inerts the
     whole shell, can't reach it. `.app-shell` sets no transform or filter, so
     it is not a containing block for the toast's `position: fixed`. -->
<Toast />

<SupportDialog bind:open={showSupport} />

{#if isServer}
  <ServerConfirm />
  {#if !$eventsConnected}
    <div class="server-reconnecting" role="status">
      {$eventsBlocked ? m.server_events_blocked() : m.server_reconnecting()}
    </div>
  {/if}
{:else}
  <CloseAppDialog
    bind:open={showCloseDialog}
    onhide={handleCloseToTray}
    onexit={handleCloseExit}
    oncancel={handleCloseCancel}
  />
{/if}

<ConfirmDialog
  bind:open={dropPrompt.open}
  title={dropPrompt.reason === 'broad'
    ? m.library_drop_broad_confirm_title()
    : dropPrompt.reason === 'many'
      ? m.library_drop_many_confirm_title()
      : m.library_drop_parent_confirm_title()}
  message={dropPromptMessage}
  confirmLabel={dropPrompt.reason === 'files'
    ? m.library_drop_share_files()
    : dropPrompt.reason === 'broad'
      ? m.library_drop_share_anyway()
      : m.library_drop_share_folders_confirm()}
  altLabel={dropPrompt.reason === 'files'
    ? plural(dropPrompt.folders.length, {
        one: m.library_drop_share_folder,
        other: m.library_drop_share_folders,
      })
    : undefined}
  danger={dropPrompt.reason === 'broad'}
  isolateMessage
  onconfirm={() => {
    const token = dropPrompt.token;
    const onlyDroppedFiles = dropPrompt.reason === 'files';
    void confirmDroppedFolders(token, onlyDroppedFiles).catch((e) =>
      toastError(translateError(e, m.error_operation_failed())),
    );
  }}
  onalt={dropPrompt.reason === 'files' ? () => {
    const token = dropPrompt.token;
    void confirmDroppedFolders(token, false).catch((e) =>
      toastError(translateError(e, m.error_operation_failed())),
    );
  } : undefined}
  oncancel={() => { void dismissDroppedFolders(dropPrompt.token).catch(() => {}); }}
  ondismiss={() => { void dismissDroppedFolders(dropPrompt.token).catch(() => {}); }}
/>

{#if policyResetLoses}
  <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
  <div
    class="policy-reset-backdrop"
    bind:this={policyResetOverlayEl}
    role="presentation"
    transition:fade={{ duration: prefersReducedMotion.current ? 0 : 150 }}
    onoutrostart={inertDuringOutro}
  >
    <div
      class="policy-reset-dialog"
      bind:this={policyResetDialogEl}
      transition:scale={{ start: 0.96, opacity: 0, duration: prefersReducedMotion.current ? 0 : 200 }}
      role="alertdialog"
      aria-modal="true"
      aria-busy={policyResetPending}
      aria-labelledby="policy-reset-title"
      aria-describedby="policy-reset-description"
      tabindex="-1"
      onkeydown={handlePolicyResetKeydown}
    >
      <h2 id="policy-reset-title">{m.layout_policy_reset_title()}</h2>
      <div id="policy-reset-description">
        <p>{policyResetBody}</p>
        {#each policyResetLoses as sentence (sentence)}
          <p class="policy-reset-reason">{sentence}</p>
        {/each}
      </div>
      {#if policyResetError}<p class="policy-reset-error">{policyResetError}</p>{/if}
      <button
        bind:this={policyResetAckBtn}
        aria-disabled={policyResetPending}
        onclick={acknowledgePolicyReset}
      >
        {policyResetPending
          ? m.layout_policy_reset_working()
          : m.layout_policy_reset_acknowledge()}
      </button>
    </div>
  </div>
{/if}
{/if}

<style>
  .server-reconnecting {
    position: fixed;
    top: 12px;
    left: 50%;
    transform: translateX(-50%);
    z-index: 9000;
    box-sizing: border-box;
    width: max-content;
    max-width: min(640px, calc(100vw - 32px));
    padding: 8px 16px;
    border-radius: var(--radius-lg);
    background: var(--warning);
    color: var(--on-warning);
    font-size: var(--font-size-sm);
    box-shadow: var(--shadow-md);
  }

  .skip-to-content {
    position: absolute;
    top: -40px;
    left: 0;
    z-index: 10000;
    padding: 8px 16px;
    background: var(--accent);
    color: var(--on-accent);
    text-decoration: none;
    font-weight: 600;
    font-size: var(--font-size-md);
    border-radius: 0 0 var(--radius-md) 0;
  }

  .skip-to-content:focus {
    top: 0;
  }

  .app-shell {
    display: flex;
    /* The second is what shows on a phone, whose browser bars cover the rest
       of the first; where it is not known the first stands. */
    height: 100vh;
    height: 100dvh;
    width: 100vw;
    overflow: hidden;
  }

  .main-area {
    flex: 1;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }

  .page-container {
    flex: 1;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }

  /*
   * Transition wrapper for the active route. Must replicate
   * `.page-container`'s layout so pages that rely on `flex: 1` to fill the
   * viewport (and their inner scroll areas) behave identically whether or
   * not this wrapper is present. `min-height: 0` lets inner overflow:auto
   * regions shrink correctly inside the flex column.
   */
  .route-view {
    flex: 1;
    display: flex;
    flex-direction: column;
    min-height: 0;
    overflow: hidden;
  }
  /* In the smallest window at a large interface size, and on a phone, a page's
     header and filters can be taller than all there is: what is below them has
     to be reachable. */
  @media (max-width: 760px) {
    .route-view {
      overflow-x: hidden;
      overflow-y: auto;
    }
  }

  .policy-reset-backdrop {
    position: fixed;
    inset: 0;
    z-index: 20000;
    display: grid;
    place-items: center;
    padding: 24px;
    background: color-mix(in srgb, #000 72%, transparent);
  }

  .policy-reset-dialog {
    width: min(560px, 100%);
    padding: 24px;
    border: 1px solid var(--danger);
    border-radius: var(--radius-lg);
    background: var(--bg-secondary);
    box-shadow: var(--shadow-lg);
  }

  .policy-reset-dialog h2 {
    margin: 0 0 12px;
  }

  .policy-reset-reason,
  .policy-reset-error {
    overflow-wrap: anywhere;
    color: var(--danger);
  }

  .policy-reset-dialog button {
    margin-top: 12px;
  }

  .policy-reset-dialog button[aria-disabled='true'] {
    cursor: wait;
    opacity: 0.65;
  }

  .init-loading {
    flex: 1;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 16px;
    color: var(--text-muted);
  }

  .init-error {
    flex: 1;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 16px;
    color: var(--danger);
    text-align: center;
    padding: 40px;
  }

  .server-unreachable {
    min-height: 100vh;
    box-sizing: border-box;
  }
</style>
