import { afterEach, describe, expect, it, vi } from 'vitest';
import { http, HttpResponse } from 'msw';
import { server } from '../msw/server';
import { auditRead, getAuditLog, getRoles, getUsers, listMyAppPasswords, updateMe } from '../../../src/lib/api';
import { clearPrefetch, duringWrite, prefetch, prefetchable } from '../../../src/lib/prefetch';

afterEach(() => {
  clearPrefetch();
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe('console prefetch', () => {
  it('shares reads across adjacent links and gives each result to just one page', async () => {
    const readRoles = vi.fn(async () => ['guest']);
    const roles = prefetchable('/roles', readRoles);
    const apps = prefetchable('/apps', async () => []);
    const settings = prefetchable('/settings', async () => 1);

    prefetch(apps, roles);
    prefetch(settings, roles);
    const result = await roles();
    result.push('changed');
    expect(readRoles).toHaveBeenCalledTimes(1);
    expect(await roles()).toEqual(['guest']);
    expect(readRoles).toHaveBeenCalledTimes(2);
  });

  it('cancels abandoned reads, but never cancels a page that is already using one', async () => {
    const load = vi.fn(async (signal?: AbortSignal) => signal);
    const roles = prefetchable('/roles', load);
    const users = prefetchable('/users', load);
    prefetch(roles, users);
    const claimed = roles();
    clearPrefetch();
    expect((await claimed)?.aborted).toBe(false);
    expect(load.mock.calls[1][0]?.aborted).toBe(true);
    expect(await users()).toBeUndefined();
  });

  it('expires unused results without requiring another navigation', async () => {
    vi.useFakeTimers();
    const load = vi.fn(async (signal?: AbortSignal) => signal);
    const users = prefetchable('/users', load);
    prefetch(users);
    vi.advanceTimersByTime(3100);
    expect(load.mock.calls[0][0]?.aborted).toBe(true);
    expect(await users()).toBeUndefined();
  });

  it('does not prefetch while a write is in flight', async () => {
    const load = vi.fn(async () => []);
    const users = prefetchable('/users', load);
    await duringWrite(async () => {
      prefetch(users);
      expect(load).not.toHaveBeenCalled();
    });
    prefetch(users);
    expect(load).toHaveBeenCalledTimes(1);
  });

  it('drops prefetched data before updating the profile', async () => {
    let name = 'Original';
    server.use(
      http.get('/api/user', () => HttpResponse.json([{ name }])),
      http.patch('/api/me', () => {
        name = 'Updated';
        return HttpResponse.json({ name });
      }),
    );
    prefetch(getUsers);
    await updateMe({ name: 'Updated' });
    expect((await getUsers())[0].name).toBe('Updated');
  });

  it('retries a failed in-flight read with normal session handling only once claimed', async () => {
    const paths: string[] = [];
    server.use(
      http.get('/api/roles', () => {
        paths.push('read');
        return paths.includes('refresh') ? HttpResponse.json([]) : new HttpResponse(null, { status: 401 });
      }),
      http.post('/api/auth/browser-refresh', () => {
        paths.push('refresh');
        return HttpResponse.json({});
      }),
    );
    prefetch(getRoles);
    expect(await getRoles()).toEqual([]);
    expect(paths).toEqual(['read', 'read', 'refresh', 'read']);
  });

  it('keeps audit results scoped to the exact user and page', async () => {
    server.use(http.get('/api/audit', ({ request }) => {
      const query = new URL(request.url).searchParams;
      return HttpResponse.json({ total: query.get('user_id') === 'alice' ? 1 : 2, entries: [] });
    }));
    prefetch(auditRead({ user_id: 'alice', limit: 50, offset: 0 }));
    expect((await getAuditLog({ user_id: 'bob', limit: 50, offset: 0 })).total).toBe(2);
    expect((await getAuditLog({ user_id: 'alice', limit: 50, offset: 0 })).total).toBe(1);
  });

  it('preserves the LDAP mode header with the prefetched credential list', async () => {
    server.use(http.get('/api/me/app-passwords', () =>
      HttpResponse.json([], { headers: { 'x-authere-ldap-password-mode': 'app_only' } })));
    prefetch(listMyAppPasswords);
    expect(await listMyAppPasswords()).toEqual({ mode: 'app_only', items: [] });
  });

  it('skips speculative reads when data saving is enabled', () => {
    const original = Object.getOwnPropertyDescriptor(navigator, 'connection');
    Object.defineProperty(navigator, 'connection', { configurable: true, value: { saveData: true } });
    try {
      const load = vi.fn(async () => []);
      prefetch(prefetchable('/roles', load));
      expect(load).not.toHaveBeenCalled();
    } finally {
      if (original) Object.defineProperty(navigator, 'connection', original);
      else Reflect.deleteProperty(navigator, 'connection');
    }
  });
});
