import { test, expect } from './fixtures';
import { createUser } from './helpers/api';

test.describe('shell navigation', () => {
  test('loads the root session once and keeps the shell through history navigation', async ({ adminPage, appURL }) => {
    let documents = 0;
    let profiles = 0;
    adminPage.on('request', request => {
      if (request.resourceType() === 'document') documents++;
      if (request.url() === `${appURL}/api/me`) profiles++;
    });

    await adminPage.goto(`${appURL}/`);
    await expect(adminPage).toHaveURL(`${appURL}/admin`);
    const nav = adminPage.getByRole('navigation', { name: 'Primary' });
    const users = nav.getByRole('link', { name: 'Users' });
    const roles = nav.getByRole('link', { name: 'Roles' });
    await expect(users).toHaveAttribute('aria-current', 'page');
    const shell = await nav.elementHandle();
    await roles.click();
    await expect(adminPage.getByRole('heading', { name: 'Roles', exact: true })).toBeVisible();
    await expect(adminPage.getByRole('main')).toBeFocused();
    await adminPage.goBack();
    await expect(users).toHaveAttribute('aria-current', 'page');
    await adminPage.goForward();
    await expect(roles).toHaveAttribute('aria-current', 'page');
    expect(await shell.evaluate(node => node.isConnected)).toBe(true);
    expect(documents).toBe(1);
    expect(profiles).toBe(1);
  });

  test('a protected route still checks an expired session', async ({ adminPage, appURL }) => {
    await adminPage.goto(`${appURL}/admin`);
    await expect(adminPage.locator('tbody tr').first()).toBeVisible();
    await adminPage.context().clearCookies();
    await adminPage.getByRole('link', { name: 'Roles' }).click();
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
