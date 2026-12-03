import { describe, expect, it, vi } from 'vitest';
import { getToken, setToken } from './api/client';

describe('API token helpers', () => {
  it('stores and clears JWT token safely', () => {
    const store = new Map<string, string>();
    vi.stubGlobal('localStorage', {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => store.set(k, v),
      removeItem: (k: string) => store.delete(k),
    });

    expect(getToken()).toBeNull();
    setToken('jwt-abc-123');
    expect(getToken()).toBe('jwt-abc-123');
    setToken(null);
    expect(getToken()).toBeNull();
  });
});
