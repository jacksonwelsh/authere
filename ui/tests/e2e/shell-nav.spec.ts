import { test, expect } from './fixtures';
import { createUser } from './helpers/api';

test.describe('shell navigation', () => {
  test('loads the root session once and keeps the shell through history navigation', async ({ adminPage, appURL }) => {
    let documents = 0;
    let profiles = 0;
    let roleReads = 0;
    adminPage.on('request', request => {
      if (request.resourceType() === 'document') documents++;
      if (request.url() === `${appURL}/api/me`) profiles++;
      if (request.url() === `${appURL}/api/roles`) roleReads++;
    });

    await adminPage.goto(`${appURL}/`);
    await expect(adminPage).toHaveURL(`${appURL}/admin`);
    const nav = adminPage.getByRole('navigation', { name: 'Primary' });
    const users = nav.getByRole('link', { name: 'Users' });
    const roles = nav.getByRole('link', { name: 'Roles' });
    await expect(users).toHaveAttribute('aria-current', 'page');
    const shell = await nav.elementHandle();
    await users.focus();
    await adminPage.keyboard.press('Tab');
    await expect(roles).toBeFocused();
    await expect.poll(() => roleReads).toBe(1);
    await expect(users).toHaveAttribute('aria-current', 'page');
    await roles.press('Enter');
    await expect(adminPage.getByRole('heading', { name: 'Roles', exact: true })).toBeVisible();
    await expect(adminPage.getByRole('region', { name: 'Roles' })).toBeVisible();
    expect(roleReads).toBe(1);
    await expect(adminPage.getByRole('main')).toBeFocused();
    await adminPage.goBack();
    await expect(users).toHaveAttribute('aria-current', 'page');
    await adminPage.goForward();
    await expect(roles).toHaveAttribute('aria-current', 'page');
    expect(await shell.evaluate(node => node.isConnected)).toBe(true);
    expect(documents).toBe(1);
    expect(profiles).toBe(1);
  });

  test('hover starts both application reads and navigation reuses pending and completed data', async ({
    adminPage: page, appURL,
  }) => {
    const reads: string[] = [];
    page.on('request', request => {
      const path = new URL(request.url()).pathname;
      if (path === '/api/applications' || path === '/api/roles') reads.push(path);
    });
    let release!: () => void;
    const pending = new Promise<void>(resolve => { release = resolve; });
    await page.route('**/api/applications', async route => {
      await pending;
      await route.continue();
    });
    await page.goto(`${appURL}/admin`);
    const apps = page.getByRole('link', { name: 'Applications' });
    try {
      const [roles] = await Promise.all([
        page.waitForResponse('**/api/roles'),
        page.waitForRequest('**/api/applications'),
        apps.hover(),
      ]);
      await roles.finished();
      await expect(page).toHaveURL(`${appURL}/admin`);
      await apps.click();
      await expect(apps).toHaveAttribute('aria-current', 'page');
    } finally {
      release();
    }
    await expect(page.getByRole('region', { name: 'Applications' })).toBeVisible();
    expect(reads.sort()).toEqual(['/api/applications', '/api/roles']);
  });

  test('a 401 on hover stays silent and the real navigation retries', async ({ adminPage: page, appURL }) => {
    await page.goto(`${appURL}/admin`);
    const authRequests: string[] = [];
    page.on('request', request => {
      if (request.url().startsWith(`${appURL}/api/auth/`)) authRequests.push(request.url());
    });
    await page.route('**/api/roles', route => route.fulfill({ status: 401 }), { times: 1 });
    const roles = page.getByRole('link', { name: 'Roles' });
    const [failure] = await Promise.all([page.waitForResponse('**/api/roles'), roles.hover()]);
    await failure.finished();
    expect(failure.status()).toBe(401);
    await expect(page).toHaveURL(`${appURL}/admin`);
    await expect(page.getByRole('status')).toHaveCount(0);
    await roles.click();
    await expect(page.getByRole('cell', { name: 'admin', exact: true })).toBeVisible();
    expect(authRequests).toEqual([]);
  });

  test('leaving the page drops prefetched data before a session change', async ({ adminPage, appURL }) => {
    await adminPage.goto(`${appURL}/admin`);
    await expect(adminPage.locator('tbody tr').first()).toBeVisible();
    const roles = adminPage.getByRole('link', { name: 'Roles' });
    const [response] = await Promise.all([adminPage.waitForResponse('**/api/roles'), roles.hover()]);
    await response.finished();
    expect(response.ok()).toBe(true);
    await adminPage.evaluate(() => window.dispatchEvent(new PageTransitionEvent('pagehide')));
    await adminPage.context().clearCookies();
    await roles.click();
    await expect(adminPage).toHaveURL(`${appURL}/login?redirect_uri=%2Fadmin%2Froles`);
  });

  test('admin navigation links are all present', async ({ adminPage, appURL }) => {
    await adminPage.goto(`${appURL}/admin`);
    const nav = adminPage.getByRole('navigation');
    await expect(nav.getByRole('link', { name: /users/i })).toBeVisible();
    await expect(nav.getByRole('link', { name: /roles/i })).toBeVisible();
    await expect(nav.getByRole('link', { name: /applications/i })).toBeVisible();
    await expect(nav.getByRole('link', { name: /invitations/i })).toBeVisible();
    await expect(nav.getByRole('link', { name: /audit/i })).toBeVisible();
    await expect(nav.getByRole('link', { name: /settings/i })).toBeVisible();
  });

  test('regular user sees account-only nav, no admin links', async ({
    page,
    adminRequest,
    appURL,
  }) => {
    await createUser(adminRequest, appURL, {
      username: 'nav_user',
      name: 'Nav User',
      email: 'navuser@example.com',
      password: 'Nav-Password-1234!',
    });

    await page.goto(`${appURL}/login`);
    await page.getByLabel('Username').fill('nav_user');
    await page.getByLabel('Password').fill('Nav-Password-1234!');
    await page.getByRole('button', { name: /^sign in$/i }).click();
    await expect(page).toHaveURL(/\/account/);

    const nav = page.getByRole('navigation');
    // No admin-only links.
    await expect(nav.getByRole('link', { name: /^users$/i })).toHaveCount(0);
    await expect(nav.getByRole('link', { name: /settings/i })).toHaveCount(0);

    await page.goto(`${appURL}/admin/audit`);
    await expect(page).toHaveURL(`${appURL}/account`);
    await expect(page.getByRole('heading', { name: 'Account', exact: true })).toBeVisible();
  });
});
