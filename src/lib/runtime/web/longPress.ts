/*
 * Right-click menus on an iPhone or iPad. Its browsers send no `contextmenu`
 * for a long press, as Android's do, so the menus of the lists could not be
 * opened there at all. This sends one to the row being held.
 */

const HOLD_MS = 500;
/** A finger is never quite still. */
const MOVED_PX = 10;
/** The rows that have a menu. Not chat, where a long press selects text. */
const HAS_MENU = 'tbody tr, [data-long-press]';
const HOLDING_CLASS = 'long-press-menus';

export function isAppleTouch(nav: Pick<Navigator, 'userAgent' | 'platform' | 'maxTouchPoints'>): boolean {
  // An iPad calls itself a Mac, which has no touch screen.
  return /iPhone|iPad|iPod/.test(nav.userAgent) || (nav.platform === 'MacIntel' && nav.maxTouchPoints > 1);
}

/** Send the menus their event. Returns what stops it. */
export function startLongPressMenus(): () => void {
  let timer: ReturnType<typeof setTimeout> | undefined;
  let from: { x: number; y: number } | null = null;
  let swallow = false;

  const cancel = () => {
    clearTimeout(timer);
    timer = undefined;
    from = null;
  };

  const start = (event: TouchEvent) => {
    cancel();
    swallow = false;
    const touch = event.touches.length === 1 ? event.touches[0] : undefined;
    const at = event.target instanceof Element ? event.target : null;
    if (!touch || !at?.closest(HAS_MENU) || at.closest('input, textarea, select')) return;
    const { clientX, clientY } = touch;
    from = { x: clientX, y: clientY };
    timer = setTimeout(() => {
      cancel();
      const menu = new MouseEvent('contextmenu', { bubbles: true, cancelable: true, clientX, clientY, button: 2 });
      at.dispatchEvent(menu);
      // Taken: lifting the finger is not a click on the row, nor beside the
      // menu, which would close it.
      swallow = menu.defaultPrevented;
    }, HOLD_MS);
  };

  const move = (event: TouchEvent) => {
    const touch = event.touches[0];
    if (from && touch && Math.hypot(touch.clientX - from.x, touch.clientY - from.y) > MOVED_PX) cancel();
  };

  const end = (event: TouchEvent) => {
    cancel();
    if (swallow && event.cancelable) event.preventDefault();
    swallow = false;
  };

  document.documentElement.classList.add(HOLDING_CLASS);
  document.addEventListener('touchstart', start, { passive: true });
  document.addEventListener('touchmove', move, { passive: true });
  // Not passive: preventing it is what keeps the click from following.
  document.addEventListener('touchend', end, { passive: false });
  document.addEventListener('touchcancel', cancel);
  return () => {
    cancel();
    document.documentElement.classList.remove(HOLDING_CLASS);
    document.removeEventListener('touchstart', start);
    document.removeEventListener('touchmove', move);
    document.removeEventListener('touchend', end);
    document.removeEventListener('touchcancel', cancel);
  };
}
