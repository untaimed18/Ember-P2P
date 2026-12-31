import * as m from '$lib/paraglide/messages';
import { addActionToast, removeToast, setToastMessage } from '$lib/stores/toast';
import { holdReload } from '../reloading';
import { loggedOut, REQUEST_HEADER } from './session';

/** `fetch`, failing as `invoke` does: in the user's language when emberd is
 *  unreachable, and back to the login when the session has ended. */
async function request(url: string, init: RequestInit): Promise<Response> {
  let response: Response;
  try {
    response = await fetch(url, { credentials: 'same-origin', ...init });
  } catch {
    throw m.web_runtime_unreachable();
  }
  if (response.status === 401) loggedOut();
  return response;
}

const coded = (code: string, message: string) => JSON.stringify({ __coded: true, code, message });

/** Have the browser save what `url` answers with. */
function saveFrom(url: string): void {
  const link = document.createElement('a');
  link.href = url;
  link.download = '';
  link.rel = 'noopener';
  document.body.appendChild(link);
  link.click();
  link.remove();
}

/** Have the browser save `url`, asked about first, so a file that is gone, or
 *  one too many at once, says so here instead of as a failed download in the
 *  browser's list. */
async function saveChecked(url: string): Promise<void> {
  const check = await request(url, { method: 'HEAD', cache: 'no-store' });
  if (check.status === 401) throw m.web_runtime_bad_status({ status: check.status });
  if (check.status === 429) {
    throw coded('server_saves_busy', 'Four files are being saved already; wait for one to finish');
  }
  if (!check.ok) throw coded('server_file_unavailable', 'That file is not in the Library');
  saveFrom(url);
}

/**
 * emberd: save a Library file (a finished download is one) to the computer
 * this browser runs on.
 */
export function saveToThisComputer(path: string): Promise<void> {
  // In the query: Apache refuses an encoded slash in the address itself.
  return saveChecked(`/api/file?path=${encodeURIComponent(path)}`);
}

/** emberd: save what a command left for this browser under `id`
 *  (`server::saved`). Fetched once, at once. */
export function saveOffered(id: string): Promise<void> {
  return saveChecked(`/api/saved/${encodeURIComponent(id)}`);
}

/** The largest file `emberd` takes, and the largest backup. */
export const MAX_UPLOAD_BYTES = 2 * 1024 ** 3;
export const MAX_BACKUP_BYTES = 4 * 1024 ** 3;

/** One sent this quickly needs no progress. */
const SHOW_PROGRESS_AFTER_MS = 1_000;

let uploading = 0;
holdReload(() => uploading > 0);

/** Send a file from this computer to `emberd` at `url`: what it answered with,
 *  `null` when the user cancelled it, or a rejection with the coded error it
 *  refused with. Shows how far it is, once it takes a moment. */
export async function uploadFile(url: string, file: File, most = MAX_UPLOAD_BYTES): Promise<unknown> {
  // Here rather than after minutes of sending, when `emberd` hangs up on it.
  if (file.size > most) throw coded('server_upload_too_large', 'That file is too large');
  uploading += 1;
  try {
    return await send(url, file);
  } finally {
    uploading -= 1;
  }
}

/** `fetch` tells nothing of how much was sent. */
function send(url: string, file: File): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    let toast: number | undefined;
    // In tens: a screen reader reads each change out.
    let tenths = 0;
    const says = () => m.server_upload_progress({ name: file.name, percent: tenths * 10 });
    const showing = setTimeout(() => {
      // Closing the notice only closes it; the upload goes on.
      toast = addActionToast('info', says(), { label: m.common_cancel(), run: () => xhr.abort() }, () => {}, 0);
    }, SHOW_PROGRESS_AFTER_MS);
    const over = () => {
      clearTimeout(showing);
      if (toast !== undefined) removeToast(toast);
    };
    xhr.upload.onprogress = (event) => {
      if (!event.lengthComputable || !event.total) return;
      const now = Math.floor((event.loaded / event.total) * 10);
      if (now === tenths) return;
      tenths = now;
      if (toast !== undefined) setToastMessage(toast, says());
    };
    xhr.onload = () => {
      over();
      if (xhr.status === 401) loggedOut();
      let reply: { ok?: unknown; error?: unknown } | null = null;
      try {
        reply = JSON.parse(xhr.responseText);
      } catch {
        // The status is all there is.
      }
      if (xhr.status >= 200 && xhr.status < 300 && reply && 'ok' in reply) resolve(reply.ok);
      else reject(reply?.error ?? m.web_runtime_bad_status({ status: xhr.status }));
    };
    xhr.onerror = () => {
      over();
      reject(m.web_runtime_unreachable());
    };
    xhr.onabort = () => {
      over();
      resolve(null);
    };
    xhr.open('POST', url);
    xhr.setRequestHeader('content-type', 'application/octet-stream');
    xhr.setRequestHeader(REQUEST_HEADER, '1');
    xhr.send(file);
  });
}

/**
 * emberd: what stands in for the desktop app's native file picker. The
 * browser's own opens, and the file chosen is sent to `emberd`; the id it is
 * kept under names it to the command that uses it. `null` when nothing was
 * chosen, or its sending was cancelled. Call it from the click itself: a
 * browser opens its picker for nothing else.
 */
export function pickAndUpload(accept?: string): Promise<string | null> {
  return new Promise((resolve, reject) => {
    const input = document.createElement('input');
    input.type = 'file';
    if (accept) input.accept = accept;
    input.hidden = true;
    document.body.appendChild(input);
    input.addEventListener(
      'cancel',
      () => {
        input.remove();
        resolve(null);
      },
      { once: true },
    );
    input.addEventListener(
      'change',
      () => {
        const file = input.files?.[0];
        input.remove();
        if (!file) {
          resolve(null);
          return;
        }
        uploadFile(`/api/upload?name=${encodeURIComponent(file.name)}`, file).then(
          (id) => resolve(typeof id === 'string' ? id : null),
          reject,
        );
      },
      { once: true },
    );
    input.click();
  });
}
