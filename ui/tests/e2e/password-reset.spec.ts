import { test, expect } from './fixtures';
import { createUser } from './helpers/api';

test('an admin can share a single-use password reset link', async ({
  adminPage, adminRequest, appURL, browser, request,
}) => {
  const user = await createUser(adminRequest, appURL, {
    username: 'reset_target',
    name: 'Reset Target',
    email: 'reset@example.com',
    password: 'Original-password-123',
  });
  const issueURL = `${appURL}/api/user/${user.id}/password-reset-link`;
  expect((await request.post(issueURL)).status()).toBe(401);

  await adminPage.goto(`${appURL}/admin`);
  const row = adminPage.getByTestId(`row-${user.id}`);
  await row.getByRole('button', { name: user.name }).click();
  const dialog = adminPage.getByRole('dialog');
  await dialog.getByRole('button', { name: 'Password', exact: true }).click();
  await dialog.getByRole('button', { name: 'Generate reset link' }).click();
  const url = await dialog.getByLabel('Password reset link').inputValue();
  expect(url.startsWith(`${appURL}/reset-password#`)).toBe(true);
  await adminPage.context().grantPermissions(['clipboard-read', 'clipboard-write']);
  await dialog.getByRole('button', { name: 'Copy link' }).click();
  await expect(adminPage.getByRole('status')).toContainText('Reset link copied.');
  expect(await adminPage.evaluate(() => navigator.clipboard.readText())).toBe(url);
  await dialog.getByRole('button', { name: 'Done' }).click();

  const recipient = await browser.newPage();
  try {
    await recipient.goto(`${appURL}/reset-password`);
    await expect(recipient.getByText(/open the full reset link/i)).toBeVisible();
    await recipient.goto(url);
    await expect(recipient).toHaveURL(`${appURL}/reset-password`);
    const password = 'Replacement-password-456';
    await recipient.getByLabel('New password', { exact: true }).fill(password);
    const confirm = recipient.getByLabel('Confirm new password');
    await confirm.fill('mismatch');
    const submit = recipient.getByRole('button', { name: 'Reset password' });
    await expect(submit).toBeDisabled();
    await confirm.fill(password);
    await submit.click();
    await expect(recipient.getByRole('heading', { name: 'Password updated' })).toBeVisible();
    expect((await recipient.request.get(`${appURL}/api/me`)).status()).toBe(401);

    await recipient.getByRole('link', { name: 'Sign in' }).click();
    await recipient.getByLabel('Username').fill(user.username);
    await recipient.getByLabel('Password').fill(password);
    await recipient.getByRole('button', { name: 'Sign in', exact: true }).click();
    await expect(recipient).toHaveURL(`${appURL}/account`);
    const forbidden = await recipient.evaluate(async path => {
      const response = await fetch(path, { method: 'POST' });
      return response.status;
    }, issueURL);
    expect(forbidden).toBe(403);

    await recipient.goto(url);
    await recipient.getByLabel('New password', { exact: true }).fill(password);
    await confirm.fill(password);
    await submit.click();
    await expect(recipient.getByRole('alert')).toContainText('invalid or expired');
  } finally {
    await recipient.close();
  }
});

test('concurrent submissions can only redeem a reset link once', async ({
  adminRequest, appURL, request,
}) => {
  const user = await createUser(adminRequest, appURL, {
    username: 'reset_race',
    name: 'Reset Race',
    email: 'reset-race@example.com',
    password: 'Original-password-123',
  });
  const response = await adminRequest.post(`/api/user/${user.id}/password-reset-link`);
  expect(response.status()).toBe(201);
  expect(response.headers()['cache-control']).toBe('no-store');
  const token = new URL((await response.json()).url).hash.slice(1);
  const submissions = await Promise.all(['First-password-123', 'Second-password-456'].map(
    new_password => request.post(`${appURL}/api/auth/reset-password`, {
      data: { token, new_password },
    }),
  ));
  expect(submissions.map(result => result.status()).sort()).toEqual([204, 400]);
});
