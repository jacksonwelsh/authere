import { test, expect } from './fixtures';
import { createUser } from './helpers/api';

test.describe('admin users', () => {
  test('opens the same user from a card or narrow table and restores focus', async ({ adminPage, adminRequest, appURL }) => {
    const user = await createUser(adminRequest, appURL, {
      username: 'test_long_username',
      name: 'Alexandra Montgomery',
      email: 'alexandra.montgomery@engineering.example.com',
      password: 'Target-Password-1234',
    });
    await adminPage.goto(`${appURL}/admin`);
    const row = adminPage.getByTestId(`row-${user.id}`);
    const card = adminPage.getByTestId(`card-${user.id}`);
    await adminPage.setViewportSize({ width: 390, height: 844 });
    await expect(card).toContainText('Alexandra Montgomery');
    await expect(row).toHaveCount(0);
    for (const width of [768, 1024]) {
      await adminPage.setViewportSize({ width, height: 768 });
      const name = row.getByRole('button', { name: user.name });
      await expect(name).toBeInViewport({ ratio: 1 });
      await expect(card).toHaveCount(0);
      await name.press('Enter');
      await adminPage.getByRole('dialog').getByRole('button', { name: 'Edit', exact: true }).click();
      await expect(adminPage.getByLabel('Full name')).toBeFocused();
      await adminPage.keyboard.press('Escape');
      await expect(adminPage.getByRole('dialog', { name: 'User details' })).toBeVisible();
      await adminPage.keyboard.press('Escape');
      await expect(name).toBeFocused();
    }
  });

  test('filters locally and follows activity through to the same user in the audit log', async ({ adminPage, adminRequest, appURL }) => {
    const user = await createUser(adminRequest, appURL, {
      username: 'directory_search', name: 'Robin Chen', email: 'robin@eng.example.com',
      password: 'Target-Password-1234',
    });
    let fetches = 0;
    adminPage.on('request', request => { if (request.url() === `${appURL}/api/user`) fetches++; });
    await adminPage.goto(`${appURL}/admin`);
    const row = adminPage.getByTestId(`row-${user.id}`);
    await expect(row).toBeVisible();
    await adminPage.keyboard.press('/');
    const search = adminPage.getByRole('searchbox');
    await expect(search).toBeFocused();
    for (const query of [' RoBin Chen ', 'DIRECTORY_', '@eng.example.com']) {
      await search.fill(query);
      await expect(adminPage.locator('tbody tr')).toHaveCount(1);
      await expect(row).toBeVisible();
    }
    await search.fill('no-such-person');
    await expect(adminPage.getByText('No users match your search.')).toBeVisible();
    await search.press('Escape');
    await expect(search).toHaveValue('');
    await expect(row).toBeVisible();
    expect(fetches).toBe(1);
    await row.getByText(user.email).click();
    const drawer = adminPage.getByRole('dialog');
    await expect(drawer.getByRole('region', { name: 'Recent activity' })).toContainText(/admin create user/i);
    const auditLink = drawer.getByRole('link', { name: 'View audit log' });
    const pages: URL[] = [];
    adminPage.on('request', request => {
      const url = new URL(request.url());
      if (url.pathname === '/api/audit') pages.push(url);
    });
    await auditLink.hover();
    await expect.poll(() => pages.length).toBe(1);
    expect(pages[0].searchParams.get('user_id')).toBe(user.id);
    await auditLink.click();
    await expect(adminPage).toHaveURL(`${appURL}/admin/audit?user_id=${user.id}`);
    await expect(adminPage.getByLabel('User ID')).toHaveValue(user.id);
    await expect(adminPage.locator('tbody tr').first()).toContainText(user.username);
    expect(pages).toHaveLength(1);
    await adminPage.reload();
    await expect(adminPage.getByLabel('User ID')).toHaveValue(user.id);
    await adminPage.getByRole('button', { name: 'Clear' }).click();
    await expect(adminPage).toHaveURL(`${appURL}/admin/audit`);
  });

  test('shows a retry when role assignments fail to load', async ({ adminPage, appURL }) => {
    await adminPage.route('**/api/users/*/roles', route => route.fulfill({ status: 503 }), { times: 1 });
    await adminPage.goto(`${appURL}/admin`);
    const row = adminPage.locator('tbody tr').filter({ hasText: 'e2e_admin' });
    await row.locator('.row-name').click();
    const dialog = adminPage.getByRole('dialog');
    await expect(dialog.getByRole('alert')).toContainText('Could not load roles');
    await expect(dialog.locator('.role-row')).toHaveCount(0);
    await dialog.getByRole('button', { name: 'Try again' }).click();
    await dialog.getByRole('button', { name: 'Manage roles' }).click();
    await expect(dialog.getByRole('button', { name: /^admin/i })).toHaveAttribute('aria-pressed', 'true');
  });

  test('keeps copying an ID separate from opening details and retries unavailable activity', async ({ adminPage, appURL }) => {
    await adminPage.context().grantPermissions(['clipboard-write']);
    await adminPage.route('**/api/audit?*', route => route.fulfill({ status: 503 }), { times: 1 });
    await adminPage.goto(`${appURL}/admin`);
    const row = adminPage.locator('tbody tr').filter({ hasText: 'e2e_admin' });
    await row.getByRole('button', { name: /Copy ID/ }).click();
    await expect(adminPage.getByRole('status')).toContainText('Copied');
    const drawer = adminPage.getByRole('dialog');
    await expect(drawer).toHaveCount(0);
    await row.getByText('e2e_admin', { exact: true }).click();
    const activity = drawer.getByRole('region', { name: 'Recent activity' });
    await expect(activity.getByRole('alert')).toContainText('Could not load events');
    await activity.getByRole('button', { name: 'Try again' }).click();
    await expect(activity.getByRole('listitem').first()).toBeVisible();
    await drawer.getByRole('button', { name: 'App passwords' }).click();
    await expect(drawer).toContainText('This user has not created any app passwords');
    await drawer.getByRole('button', { name: 'Back' }).click();
    await expect(activity).toBeVisible();
  });

  test('creates a new user via the modal form', async ({ adminPage, appURL }) => {
    await adminPage.goto(`${appURL}/admin`);

    await adminPage.getByRole('button', { name: /add user/i }).click();
    const modal = adminPage.getByRole('dialog');
    await modal.getByLabel('Username').fill('made_via_ui');
    await modal.getByLabel('Full name').fill('Made Via UI');
    await modal.getByLabel('Email').fill('made@example.com');
    await modal.getByLabel('Password').fill('UiCreated-Password-1');
    await modal.getByRole('button', { name: /create user/i }).click();

    await expect(adminPage.locator('tr', { hasText: 'made_via_ui' })).toBeVisible();
  });

  test('edits an existing user', async ({ adminPage, adminRequest, appURL }) => {
    const user = await createUser(adminRequest, appURL, {
      username: 'edit_target',
      name: 'Edit Target',
      email: 'edit@example.com',
      password: 'Target-Password-1234',
    });

    await adminPage.goto(`${appURL}/admin`);
    const row = adminPage.getByTestId(`row-${user.id}`);
    await row.getByRole('button', { name: user.name }).click();
    const modal = adminPage.getByRole('dialog');
    await modal.getByRole('button', { name: 'Edit' }).click();
    await modal.getByLabel('Full name').fill('Edit Target (Updated)');
    await modal.getByRole('button', { name: /save changes/i }).click();

    await expect(row).toContainText('Edit Target (Updated)');
  });

  test('assigns the admin role and removes it again', async ({ adminPage, adminRequest, appURL }) => {
    const user = await createUser(adminRequest, appURL, {
      username: 'promote_me',
      name: 'Promote Me',
      email: 'promote@example.com',
      password: 'Promote-Password-1',
    });

    await adminPage.goto(`${appURL}/admin`);
    const row = adminPage.getByTestId(`row-${user.id}`);
    await row.getByRole('button', { name: user.name }).click();
    const modal = adminPage.getByRole('dialog');
    await modal.getByRole('button', { name: 'Manage roles' }).click();
    // Role-picker rows are <button> elements whose accessible name is the
    // role name + description ("admin Full administrative access"). Match the
    // admin row by text rather than an exact name.
    const adminRow = modal.locator('button.role-row', { hasText: /admin/ });
    await adminRow.click();
    await expect(adminPage.getByRole('status')).toContainText(/assigned admin\./i);

    await adminRow.click();
    await expect(adminPage.getByRole('status').last()).toContainText(/removed admin\./i);
  });
});
