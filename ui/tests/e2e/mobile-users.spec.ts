import { test, expect } from './fixtures';
import { createUser } from './helpers/api';

test.describe('mobile admin users', () => {
  test('adds a user via the full-screen modal', async ({ adminPage, appURL }) => {
    await adminPage.goto(`${appURL}/admin`);

    // "Add user" is above the fold on the Users page header — unaffected by the drawer.
    await adminPage.getByRole('button', { name: /add user/i }).click();
    const modal = adminPage.getByRole('dialog');
    await modal.getByLabel('Username').fill('mobile_made');
    await modal.getByLabel('Full name').fill('Mobile Made');
    await modal.getByLabel('Email').fill('mobile-made@example.com');
    await modal.getByLabel('Password').fill('MobileUI-Password-1');
    await modal.getByRole('button', { name: /create user/i }).click();

    // After creation the new record appears as a card in the mobile variant.
    // Scope to cards only — the table markup is still in the DOM but hidden by CSS.
    await expect(
      adminPage.locator('[data-testid^="card-"]').filter({ hasText: 'mobile_made' }),
    ).toBeVisible();
  });

  test('edits an existing user via the overflow action menu', async ({
    adminPage,
    adminRequest,
    appURL,
  }) => {
    const user = await createUser(adminRequest, appURL, {
      username: 'mobile_edit',
      name: 'Mobile Edit',
      email: 'mobile-edit@example.com',
      password: 'MobileEdit-Password-1',
    });

    await adminPage.goto(`${appURL}/admin`);

    // The mobile variant exposes each row as a card with an overflow ⋯ menu.
    const card = adminPage.getByTestId(`card-${user.id}`);
    await expect(card).toBeVisible();
    await card.getByTestId('action-menu-trigger').click();

    // The menu is rendered in the DOM adjacent to the trigger.
    const menu = adminPage.getByTestId('action-menu');
    await menu.getByRole('button', { name: /^edit$/i }).click();

    const modal = adminPage.getByRole('dialog');
    await modal.getByLabel('Full name').fill('Mobile Edit (Updated)');
    await modal.getByRole('button', { name: /save changes/i }).click();

    await expect(adminPage.getByTestId(`card-${user.id}`)).toContainText('Mobile Edit (Updated)');
  });
});

test('setting a password directly invalidates the link generated on mobile', async ({
  adminPage, adminRequest, appURL, request,
}) => {
  const user = await createUser(adminRequest, appURL, {
    username: 'mobile_reset',
    name: 'Mobile Reset',
    email: 'mobile-reset@example.com',
    password: 'Original-password-123',
  });
  await adminPage.goto(`${appURL}/admin`);
  const card = adminPage.getByTestId(`card-${user.id}`);
  async function openPasswordDialog() {
    await card.getByTestId('action-menu-trigger').click();
    await adminPage.getByTestId('action-menu').getByRole('button', { name: 'Password', exact: true }).click();
  }
  const dialog = adminPage.getByRole('dialog');
  await openPasswordDialog();
  await dialog.getByRole('button', { name: 'Generate reset link' }).click();
  const url = await dialog.getByLabel('Password reset link').inputValue();
  await dialog.getByRole('button', { name: 'Done' }).click();

  await openPasswordDialog();
  await expect(dialog.getByLabel('Password reset link')).toHaveCount(0);
  const password = 'Changed-by-admin-456';
  await dialog.getByLabel('New password', { exact: true }).fill(password);
  await dialog.getByLabel('Confirm new password').fill(password);
  await dialog.getByRole('button', { name: 'Set password' }).click();
  await expect(dialog).toHaveCount(0);

  const reset = await request.post(`${appURL}/api/auth/reset-password`, {
    data: { token: new URL(url).hash.slice(1), new_password: 'Stale-link-password' },
  });
  expect(reset.status()).toBe(400);
  const login = await request.post(`${appURL}/api/login`, {
    data: { username: user.username, password },
  });
  expect(login.ok()).toBe(true);
});
