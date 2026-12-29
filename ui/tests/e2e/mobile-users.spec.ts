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
    await expect(
      adminPage.locator('[data-testid^="card-"]').filter({ hasText: 'mobile_made' }),
    ).toBeVisible();
  });

  test('edits an existing user via the full-screen drawer', async ({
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

    const card = adminPage.getByTestId(`card-${user.id}`);
    await expect(card).toBeVisible();
    await card.getByRole('button', { name: user.name }).click();
    const modal = adminPage.getByRole('dialog');
    await expect(modal).toBeInViewport({ ratio: 1 });
    await modal.getByRole('button', { name: 'Edit' }).click();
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
  await card.getByRole('button', { name: user.name }).click();
  const dialog = adminPage.getByRole('dialog');
  const passwordButton = dialog.getByRole('button', { name: 'Password', exact: true });
  await passwordButton.click();
  await dialog.getByRole('button', { name: 'Generate reset link' }).click();
  const url = await dialog.getByLabel('Password reset link').inputValue();
  await dialog.getByRole('button', { name: 'Done' }).click();

  await passwordButton.click();
  await expect(dialog.getByLabel('Password reset link')).toHaveCount(0);
  const password = 'Changed-by-admin-456';
  await dialog.getByLabel('New password', { exact: true }).fill(password);
  await dialog.getByLabel('Confirm new password').fill(password);
  await dialog.getByRole('button', { name: 'Set password' }).click();
  await expect(passwordButton).toBeVisible();

  const reset = await request.post(`${appURL}/api/auth/reset-password`, {
    data: { token: new URL(url).hash.slice(1), new_password: 'Stale-link-password' },
  });
  expect(reset.status()).toBe(400);
  const login = await request.post(`${appURL}/api/login`, {
    data: { username: user.username, password },
  });
  expect(login.ok()).toBe(true);
});
