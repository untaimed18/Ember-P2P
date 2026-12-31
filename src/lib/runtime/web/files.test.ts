import { get } from 'svelte/store';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import * as m from '$lib/paraglide/messages';
import { clearAllToasts, toasts } from '$lib/stores/toast';
import { reloadHeld } from '../reloading';
import * as session from './session';
import { MAX_UPLOAD_BYTES, pickAndUpload, saveOffered, saveToThisComputer, uploadFile } from './files';

const { REQUEST_HEADER } = session;
vi.mock('./session', async (original) => ({
  ...(await original<typeof import('./session')>()),
  loggedOut: vi.fn(),
}));

/** The hidden `<input type="file">` the picker stands in with. */
class FakeInput {
  type = '';
  accept = '';
  hidden = false;
  files: File[] | null = null;
  removed = false;
  clicked = false;
  href = '';
  private listeners = new Map<string, () => void>();
  addEventListener(name: string, listener: () => void) {
    this.listeners.set(name, listener);
  }
  click() {
    this.clicked = true;
  }
  remove() {
    this.removed = true;
  }
  fire(name: string) {
    this.listeners.get(name)?.();
  }
}

class FakeRequest {
  static made: FakeRequest[] = [];
  upload: { onprogress?: (event: { lengthComputable: boolean; loaded: number; total: number }) => void } = {};
  onload?: () => void;
  onerror?: () => void;
  onabort?: () => void;
  status = 0;
  responseText = '';
  method = '';
  url = '';
  headers: Record<string, string> = {};
  sent: unknown;
  constructor() {
    FakeRequest.made.push(this);
  }
  open(method: string, url: string) {
    this.method = method;
    this.url = url;
  }
  setRequestHeader(name: string, value: string) {
    this.headers[name] = value;
  }
  send(body: unknown) {
    this.sent = body;
  }
  abort() {
    this.onabort?.();
  }
  answer(status: number, body: unknown) {
    this.status = status;
    this.responseText = typeof body === 'string' ? body : JSON.stringify(body);
    this.onload?.();
  }
}

let input: FakeInput;
const request = () => FakeRequest.made[FakeRequest.made.length - 1];

beforeEach(() => {
  input = new FakeInput();
  FakeRequest.made = [];
  vi.stubGlobal('document', {
    createElement: vi.fn(() => input),
    body: { appendChild: vi.fn() },
  });
  vi.stubGlobal('XMLHttpRequest', FakeRequest);
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.mocked(session.loggedOut).mockClear();
  clearAllToasts();
});

describe('a file saved to this computer', () => {
  it('says emberd is unreachable', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => { throw new TypeError('Failed to fetch'); }));
    await expect(saveToThisComputer('C:\\films\\a.mkv')).rejects.toBe(m.web_runtime_unreachable());
    expect(session.loggedOut).not.toHaveBeenCalled();
  });

  it.each([
    [401, /401/, 1],
    [404, /server_file_unavailable/, 0],
    [429, /server_saves_busy/, 0],
  ])('says why it cannot be saved: %i', async (status, says, loggedOut) => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(null, { status })));
    await expect(saveToThisComputer('x')).rejects.toMatch(says);
    await expect(saveOffered('x')).rejects.toMatch(says);
    expect(input.clicked).toBe(false);
    expect(session.loggedOut).toHaveBeenCalledTimes(loggedOut * 2);
  });

  it('is asked for in the query, whole', async () => {
    const fetch = vi.fn(async () => new Response(null, { status: 200 }));
    vi.stubGlobal('fetch', fetch);
    await saveToThisComputer('/srv/a+b & c.mkv');
    expect(input.clicked).toBe(true);
    expect(input.href).toBe('/api/file?path=%2Fsrv%2Fa%2Bb%20%26%20c.mkv');
    expect((fetch.mock.calls[0] as unknown as [string, RequestInit])[1].method).toBe('HEAD');
  });
});

describe('a file sent from the browser', () => {
  it('goes to emberd under its own name, and the id it is kept under comes back', async () => {
    const picked = pickAndUpload('.p2p,.dat');
    expect(input.clicked && input.hidden && input.type === 'file').toBe(true);
    expect(input.accept).toBe('.p2p,.dat');
    input.files = [new File(['ranges'], 'my list #2.p2p')];
    input.fire('change');
    expect(request().method).toBe('POST');
    expect(request().url).toBe(`/api/upload?name=${encodeURIComponent('my list #2.p2p')}`);
    expect(request().headers[REQUEST_HEADER]).toBe('1');
    request().answer(200, { ok: '0123456789abcdef0123456789abcdef' });
    await expect(picked).resolves.toBe('0123456789abcdef0123456789abcdef');
    expect(input.removed).toBe(true);
  });

  it('is nothing when the picker is closed or nothing is chosen', async () => {
    const cancelled = pickAndUpload();
    input.fire('cancel');
    await expect(cancelled).resolves.toBeNull();
    expect(input.removed).toBe(true);

    input = new FakeInput();
    const empty = pickAndUpload();
    input.fire('change');
    await expect(empty).resolves.toBeNull();
    expect(FakeRequest.made).toHaveLength(0);
  });

  it('is not sent at all when it is too large', async () => {
    const huge = { name: 'big.zip', size: MAX_UPLOAD_BYTES + 1 } as File;
    await expect(uploadFile('/api/upload?name=x', huge)).rejects.toMatch(/server_upload_too_large/);
    expect(FakeRequest.made).toHaveLength(0);
  });

  it('rejects with what emberd refused it with, or answered', async () => {
    const file = new File(['x'], 'x');
    const coded = '{"__coded":true,"code":"server_upload_failed","message":"no"}';
    const refused = uploadFile('/api/upload?name=x', file);
    request().answer(400, { error: coded });
    await expect(refused).rejects.toBe(coded);
    const gateway = uploadFile('/api/upload?name=x', file);
    request().answer(502, '<html>Bad gateway</html>');
    await expect(gateway).rejects.toMatch(/502/);
    const ended = uploadFile('/api/upload?name=x', file);
    request().answer(401, '');
    await expect(ended).rejects.toMatch(/401/);
    expect(session.loggedOut).toHaveBeenCalledTimes(1);
    const unreachable = uploadFile('/api/upload?name=x', file);
    request().onerror?.();
    await expect(unreachable).rejects.toBe(m.web_runtime_unreachable());
  });

  it('shows how far it is, and can be cancelled', async () => {
    vi.useFakeTimers();
    const sending = uploadFile('/api/upload?name=x', new File(['x'], 'film.mkv'));
    expect(reloadHeld()).toBe(true);
    expect(get(toasts)).toHaveLength(0);
    request().upload.onprogress?.({ lengthComputable: true, loaded: 25, total: 100 });
    vi.advanceTimersByTime(1_000);
    expect(get(toasts)[0].message).toBe(m.server_upload_progress({ name: 'film.mkv', percent: 20 }));
    request().upload.onprogress?.({ lengthComputable: true, loaded: 71, total: 100 });
    expect(get(toasts)[0].message).toBe(m.server_upload_progress({ name: 'film.mkv', percent: 70 }));
    get(toasts)[0].action?.run();
    await expect(sending).resolves.toBeNull();
    expect(get(toasts)).toHaveLength(0);
    expect(reloadHeld()).toBe(false);
  });

  it('goes on when only its notice is closed', async () => {
    vi.useFakeTimers();
    const sending = uploadFile('/api/upload?name=x', new File(['x'], 'film.mkv'));
    vi.advanceTimersByTime(1_000);
    clearAllToasts();
    request().upload.onprogress?.({ lengthComputable: true, loaded: 90, total: 100 });
    request().answer(200, { ok: 'id' });
    await expect(sending).resolves.toBe('id');
  });
});
