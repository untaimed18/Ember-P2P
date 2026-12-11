import { writable } from 'svelte/store';
import { getCurrentWebview } from '@tauri-apps/api/webview';
import { getCurrentWindow } from '@tauri-apps/api/window';

const browser = typeof window !== 'undefined';

/** `auto`, or a fixed zoom factor from [`INTERFACE_SIZES`]. */
export type InterfaceSize = 'auto' | number;

/** The sizes Settings offers and Ctrl+/Ctrl− step through. */
export const INTERFACE_SIZES = [0.8, 0.9, 1, 1.1, 1.25, 1.5] as const;

/**
 * The window size, in CSS pixels at 100%, that every page is laid out to fit.
 * A smaller window, from a small screen or a high Windows display scale, is
 * shrunk to it rather than cutting text and controls off.
 */
export const AUTO_DESIGN_WIDTH = 1280;
export const AUTO_DESIGN_HEIGHT = 720;

/** The smallest Auto goes: below it text is too small to read comfortably,
 *  and the layouts take over from there. */
export const AUTO_MIN = 0.8;

// Shared by the main and chat windows: same origin, same storage.
const STORAGE_KEY = 'ember-interface-size';

/** The zoom Auto picks for a window `width` × `height` CSS pixels at 100%:
 *  never larger than 100%, since Windows display scaling already enlarges
 *  Ember on a screen that needs it. */
export function autoScale(width: number, height: number): number {
  if (!(width > 0) || !(height > 0)) return 1;
  const fit = Math.min(width / AUTO_DESIGN_WIDTH, height / AUTO_DESIGN_HEIGHT, 1);
  return Math.max(AUTO_MIN, Math.floor(fit * 100) / 100);
}

/** The next size up (`direction` 1) or down (-1) from the zoom in use now. */
export function stepInterfaceSize(current: number, direction: 1 | -1): number {
  if (direction > 0) return INTERFACE_SIZES.find((s) => s > current + 0.001) ?? INTERFACE_SIZES[INTERFACE_SIZES.length - 1];
  return [...INTERFACE_SIZES].reverse().find((s) => s < current - 0.001) ?? INTERFACE_SIZES[0];
}

export function parseInterfaceSize(value: string | null): InterfaceSize {
  const n = Number(value);
  return INTERFACE_SIZES.some((s) => s === n) ? n : 'auto';
}

function readStored(): InterfaceSize {
  try {
    return parseInterfaceSize(localStorage.getItem(STORAGE_KEY));
  } catch {
    return 'auto';
  }
}

function writeStored(size: InterfaceSize): void {
  try {
    if (size === 'auto') localStorage.removeItem(STORAGE_KEY);
    else localStorage.setItem(STORAGE_KEY, String(size));
  } catch {
    // The size still applies for this session.
  }
}

function hasTauri(): boolean {
  // In a browser (emberd's web interface, or the Vite preview) the browser's
  // own zoom does this, and there is no webview to set.
  return browser && '__TAURI_INTERNALS__' in window;
}

/** The size chosen: `auto` or a fixed factor. */
export const interfaceSize = writable<InterfaceSize>(browser ? readStored() : 'auto');

/** The zoom in use now, which Auto works out from the window. */
export const interfaceZoom = writable<number>(1);

// Unknown until set: the webview keeps its zoom across a reload (a language
// change reloads), so a fresh page cannot assume 100%.
let applied = Number.NaN;
let chosen: InterfaceSize = 'auto';
let fitWindow = true;
let generation = 0;

/** The zoom in use, for stepping from: 100% until one has been set. */
function currentZoom(): number {
  return Number.isFinite(applied) ? applied : 1;
}

/** The window's size in CSS pixels at 100%, read from the window rather than
 *  from the page, whose size is in zoomed pixels. */
async function windowSizeAt100(): Promise<[number, number]> {
  try {
    const win = getCurrentWindow();
    const [size, scale] = await Promise.all([win.innerSize(), win.scaleFactor()]);
    return [size.width / scale, size.height / scale];
  } catch {
    return [window.innerWidth * currentZoom(), window.innerHeight * currentZoom()];
  }
}

async function apply(): Promise<void> {
  const run = ++generation;
  let zoom: number;
  if (chosen !== 'auto') zoom = chosen;
  else if (!fitWindow) zoom = 1;
  else {
    const [width, height] = await windowSizeAt100();
    // A later choice or resize has already superseded this one.
    if (run !== generation) return;
    zoom = autoScale(width, height);
  }
  interfaceZoom.set(zoom);
  if (Math.abs(zoom - applied) < 0.005) return;
  applied = zoom;
  void getCurrentWebview()
    .setZoom(zoom)
    .catch((error) => console.warn('Failed to set the interface size:', error));
}

/** Choose a size, remember it, and apply it at once. */
export function setInterfaceSize(size: InterfaceSize): void {
  chosen = size;
  interfaceSize.set(size);
  if (browser) writeStored(size);
  if (hasTauri()) void apply();
}

let cleanup: (() => void) | null = null;

/**
 * Apply the remembered size and keep it applied: Auto follows the window as
 * it is resized, Ctrl+/Ctrl− step through the sizes and Ctrl+0 returns to
 * Auto (the webview's own zoom keys are off, or the size they set would be
 * lost on the next resize), and a size chosen in one window reaches the other.
 *
 * `fit` off is for a window laid out to be narrow, as the chat window is:
 * there Auto is 100%, and only a fixed size changes it.
 */
export function initInterfaceScale(fit = true): void {
  if (!hasTauri()) return;
  cleanup?.();
  fitWindow = fit;
  chosen = readStored();
  interfaceSize.set(chosen);
  applied = Number.NaN;
  void apply();

  let timer: ReturnType<typeof setTimeout> | undefined;
  const onResize = () => {
    if (chosen !== 'auto') return;
    clearTimeout(timer);
    timer = setTimeout(() => void apply(), 120);
  };
  const onKey = (e: KeyboardEvent) => {
    if (!(e.ctrlKey || e.metaKey) || e.altKey) return;
    let next: InterfaceSize | null = null;
    if (e.key === '+' || e.key === '=' || e.code === 'NumpadAdd') next = stepInterfaceSize(currentZoom(), 1);
    else if (e.key === '-' || e.code === 'NumpadSubtract') next = stepInterfaceSize(currentZoom(), -1);
    // By the character, not the key: with NumLock off the numpad's 0 is
    // Insert, and Ctrl+Insert is copy.
    else if (e.key === '0') next = 'auto';
    if (next === null) return;
    e.preventDefault();
    setInterfaceSize(next);
  };
  const onStorage = (e: StorageEvent) => {
    if (e.key !== STORAGE_KEY && e.key !== null) return;
    chosen = readStored();
    interfaceSize.set(chosen);
    void apply();
  };
  window.addEventListener('resize', onResize);
  window.addEventListener('keydown', onKey);
  window.addEventListener('storage', onStorage);
  cleanup = () => {
    clearTimeout(timer);
    window.removeEventListener('resize', onResize);
    window.removeEventListener('keydown', onKey);
    window.removeEventListener('storage', onStorage);
  };
}

export function cleanupInterfaceScale(): void {
  cleanup?.();
  cleanup = null;
}
