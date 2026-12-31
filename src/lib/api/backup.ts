import { invoke } from '@tauri-apps/api/core';
import * as m from '$lib/paraglide/messages';
import { isServer } from '$lib/runtime';
import { MAX_BACKUP_BYTES, saveOffered, uploadFile } from '$lib/runtime/web/files';

export interface BackupSummary {
  path: string;
  bytes: number;
  files: number;
  /** Unix seconds. */
  created_at: number;
  /** Files left out: `chat-history.key`, unreadable while chat is locked, and
   *  recovery files too large for a backup, which Ember makes again. */
  skipped: string[];
  /** emberd: what the browser fetches it by, once. */
  saved_id?: string;
}

export interface BackupPreview {
  app_version: string;
  created_at: number;
  schema_version: number;
  files: string[];
  total_bytes: number;
  includes_identity: boolean;
  /** The backup's database is newer than this build can open, so a restore
   *  would be refused. */
  schema_too_new: boolean;
  /** Profile files the backup does not carry, which keep this device's copy. */
  missing: string[];
  /** The backup brings a database but no chat-history key, so this device's
   *  key is set aside and chat history stays locked after the restore. */
  chat_key_set_aside: boolean;
}

export interface RestoreSummary {
  /** Files written to the staging directory, applied on the next launch. */
  staged: string[];
  /** Profile files the backup does not carry, which keep this device's copy. */
  missing: string[];
  /** See `BackupPreview.chat_key_set_aside`. */
  chat_key_set_aside: boolean;
  app_version: string;
  created_at: number;
}

export interface PendingRestoreStatus {
  pending: boolean;
  /** Unix seconds; 0 when nothing is staged. */
  staged_at: number;
  /** Unix seconds after which a launch discards the restore instead of
   *  applying it; 0 when nothing is staged or the restore never expires. */
  expires_at: number;
  app_version: string;
  files: number;
}

/** Write an encrypted profile backup. The save location is chosen in a native
 *  dialog; on emberd the browser saves it, and `path` is the name it saves
 *  it as. `webviewPrefs` is the window's own preferences, from `collectBackupPrefs`.
 *  emberd asks for the web interface's password again, as `webPassword`. */
export async function exportBackup(
  passphrase: string,
  webviewPrefs: Record<string, string> | null,
  webPassword = '',
): Promise<BackupSummary | null> {
  if (isServer) {
    const summary = await invoke<BackupSummary>('export_backup_for_download', { passphrase, webviewPrefs, webPassword });
    if (summary.saved_id) await saveOffered(summary.saved_id);
    return summary;
  }
  return invoke('export_backup', {
    passphrase,
    webviewPrefs,
    title: m.picker_backup_save(),
    filter: m.picker_filter_backup(),
  });
}

/** emberd: send a backup from the browser's computer, chosen for restore as
 *  {@link pickBackupFile} chooses one. False when the user cancelled it. */
export async function uploadBackupFile(file: File): Promise<boolean> {
  return (await uploadFile('/api/backup', file, MAX_BACKUP_BYTES)) !== null;
}

/** The window preferences a restore applied at this launch brought back, once. */
export async function takePendingRestoredPrefs(): Promise<Record<string, string> | null> {
  return invoke('take_pending_restored_prefs');
}

/** Native open-dialog for restore. Returns the display path, or null if cancelled. */
export async function pickBackupFile(): Promise<string | null> {
  return invoke('pick_backup_file', { title: m.picker_backup_open(), filter: m.picker_filter_backup() });
}

/** Forget a previously picked restore file. */
export async function clearPickedBackup(): Promise<void> {
  return invoke('clear_picked_backup');
}

/** Decrypt and inspect the backup picked via `pickBackupFile`. */
export async function previewBackup(passphrase: string): Promise<BackupPreview> {
  return invoke('preview_backup', { passphrase });
}

/** Take only the chat key from the picked backup, for a locked history. Used
 *  from the next start. */
export async function restoreChatKeyFromBackup(passphrase: string): Promise<void> {
  return invoke('restore_chat_key_from_backup', { passphrase });
}

/** Give up on a locked chat history and start with a new key, from the next
 *  start. */
export async function startChatOver(): Promise<void> {
  return invoke('start_chat_over');
}

/** Something Ember kept of the data it replaced. */
export interface OldDataCopy {
  name: string;
  /** What a restore took the place of, a database that was damaged, or files of
   *  a finished restore that could not be removed then. */
  kind: 'restore' | 'damaged' | 'leftover';
  /** In Unix seconds, 0 when its name does not tell. */
  created_at: number;
  size: number;
}

export async function listOldDataCopies(): Promise<OldDataCopy[]> {
  return invoke('list_old_data_copies');
}

export async function deleteOldDataCopy(name: string): Promise<void> {
  return invoke('delete_old_data_copy', { name });
}

/** Stage the picked backup; contents are swapped in during the next launch.
 *  emberd asks for the web interface's password again, as `webPassword`. */
export async function importBackup(passphrase: string, webPassword = ''): Promise<RestoreSummary> {
  return invoke('import_backup', isServer ? { passphrase, webPassword } : { passphrase });
}

/** What the next launch will apply, if anything. */
export async function pendingRestoreStatus(): Promise<PendingRestoreStatus> {
  return invoke('pending_restore_status');
}

/** Throw away a staged restore so the next launch changes nothing. */
export async function discardPendingRestore(): Promise<void> {
  return invoke('discard_pending_restore');
}
