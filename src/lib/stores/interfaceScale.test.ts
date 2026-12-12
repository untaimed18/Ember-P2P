import { describe, expect, it, vi } from 'vitest';

vi.mock('@tauri-apps/api/webview', () => ({ getCurrentWebview: vi.fn() }));
vi.mock('@tauri-apps/api/window', () => ({ getCurrentWindow: vi.fn() }));

import {
  AUTO_MIN,
  INTERFACE_SIZES,
  autoScale,
  parseInterfaceSize,
  stepInterfaceSize,
} from './interfaceScale';

describe('autoScale', () => {
  it('leaves a window that fits the layout at 100%, however large', () => {
    expect(autoScale(1280, 720)).toBe(1);
    expect(autoScale(1400, 900)).toBe(1);
    expect(autoScale(3840, 2160)).toBe(1);
  });

  it('shrinks a smaller window to fit, by its tighter side', () => {
    // A 1366x768 laptop at 125%, maximized: the height is what runs out.
    expect(autoScale(1093, 580)).toBe(0.8);
    expect(autoScale(1152, 700)).toBe(0.9);
    expect(autoScale(1100, 720)).toBe(0.85);
  });

  it('stops at the smallest size that stays readable', () => {
    expect(autoScale(900, 600)).toBe(AUTO_MIN);
    expect(autoScale(400, 300)).toBe(AUTO_MIN);
  });

  it('treats a window not laid out yet as fitting', () => {
    expect(autoScale(0, 0)).toBe(1);
    expect(autoScale(Number.NaN, 700)).toBe(1);
  });
});

describe('stepInterfaceSize', () => {
  it('moves to the next size either way and stops at the ends', () => {
    expect(stepInterfaceSize(1, 1)).toBe(1.1);
    expect(stepInterfaceSize(1, -1)).toBe(0.9);
    expect(stepInterfaceSize(INTERFACE_SIZES[INTERFACE_SIZES.length - 1], 1)).toBe(1.5);
    expect(stepInterfaceSize(INTERFACE_SIZES[0], -1)).toBe(0.8);
  });

  it('steps from a size Auto chose between two of the fixed ones', () => {
    expect(stepInterfaceSize(0.85, 1)).toBe(0.9);
    expect(stepInterfaceSize(0.85, -1)).toBe(0.8);
  });
});

describe('parseInterfaceSize', () => {
  it('keeps only the sizes on offer', () => {
    expect(parseInterfaceSize('1.25')).toBe(1.25);
    expect(parseInterfaceSize('auto')).toBe('auto');
    expect(parseInterfaceSize(null)).toBe('auto');
    expect(parseInterfaceSize('3')).toBe('auto');
    expect(parseInterfaceSize('')).toBe('auto');
  });
});
