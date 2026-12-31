import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { isAppleTouch, startLongPressMenus } from './longPress';

/** As much of an element as the long press asks: what it is in. */
class FakeElement extends EventTarget {
  constructor(private readonly inside: string[]) {
    super();
  }
  closest(selector: string) {
    return selector.split(', ').some((one) => this.inside.includes(one)) ? this : null;
  }
}

class FakeMouseEvent extends Event {
  clientX: number;
  clientY: number;
  constructor(type: string, init: MouseEventInit) {
    super(type, init);
    this.clientX = init.clientX ?? 0;
    this.clientY = init.clientY ?? 0;
  }
}

describe('a long press on an iPhone', () => {
  const classes = new Set<string>();
  let page: EventTarget;
  let stop: () => void;
  let menu: ReturnType<typeof vi.fn>;

  const element = (...inside: string[]) => {
    const made = new FakeElement(inside);
    made.addEventListener('contextmenu', menu as unknown as EventListener);
    return made;
  };

  /** The event as it bubbles up to the page. */
  function touch(type: string, target: FakeElement, x = 10, y = 10, fingers = 1) {
    const event = new Event(type, { cancelable: true });
    const at = { clientX: x, clientY: y };
    Object.defineProperty(event, 'target', { value: target });
    Object.assign(event, { touches: type === 'touchend' ? [] : Array.from({ length: fingers }, () => at) });
    page.dispatchEvent(event);
    return event;
  }

  beforeEach(() => {
    vi.useFakeTimers();
    menu = vi.fn((event: Event) => event.preventDefault());
    page = Object.assign(new EventTarget(), {
      documentElement: { classList: { add: (c: string) => classes.add(c), remove: (c: string) => classes.delete(c) } },
    });
    vi.stubGlobal('document', page);
    vi.stubGlobal('Element', FakeElement);
    vi.stubGlobal('MouseEvent', FakeMouseEvent);
    stop = startLongPressMenus();
  });

  afterEach(() => {
    stop();
    expect(classes.size).toBe(0);
    vi.unstubAllGlobals();
    vi.useRealTimers();
  });

  it('opens the menu of the row, and lifting the finger clicks nothing', () => {
    const cell = element('tbody tr');
    touch('touchstart', cell, 40, 50);
    vi.advanceTimersByTime(499);
    expect(menu).not.toHaveBeenCalled();
    vi.advanceTimersByTime(1);
    expect(menu).toHaveBeenCalledTimes(1);
    expect(menu.mock.calls[0][0]).toMatchObject({ clientX: 40, clientY: 50 });
    expect(touch('touchend', cell).defaultPrevented).toBe(true);
    expect(touch('touchend', cell).defaultPrevented).toBe(false);
  });

  it('leaves the click alone where nothing took the menu', () => {
    menu.mockImplementation(() => {});
    const folder = element('[data-long-press]');
    touch('touchstart', folder);
    vi.advanceTimersByTime(500);
    expect(menu).toHaveBeenCalledTimes(1);
    expect(touch('touchend', folder).defaultPrevented).toBe(false);
  });

  it('is not a tap, a scroll, two fingers, a field or chat', () => {
    const row = element('tbody tr');
    touch('touchstart', row);
    expect(touch('touchend', row).defaultPrevented).toBe(false);
    vi.advanceTimersByTime(600);
    touch('touchstart', row);
    touch('touchmove', row, 10, 40);
    vi.advanceTimersByTime(600);
    touch('touchstart', row, 10, 10, 2);
    vi.advanceTimersByTime(600);
    touch('touchstart', element('tbody tr', 'input'));
    vi.advanceTimersByTime(600);
    touch('touchstart', element());
    vi.advanceTimersByTime(600);
    expect(menu).not.toHaveBeenCalled();
  });

  it('is for iPhones and iPads alone', () => {
    const nav = (userAgent: string, platform = '', maxTouchPoints = 0) => ({ userAgent, platform, maxTouchPoints });
    expect(isAppleTouch(nav('Mozilla/5.0 (iPhone; CPU iPhone OS 19_0 like Mac OS X)'))).toBe(true);
    expect(isAppleTouch(nav('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)', 'MacIntel', 5))).toBe(true);
    expect(isAppleTouch(nav('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)', 'MacIntel', 0))).toBe(false);
    expect(isAppleTouch(nav('Mozilla/5.0 (Linux; Android 16) Chrome/150', 'Linux armv8l', 5))).toBe(false);
  });
});
