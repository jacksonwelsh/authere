import { test, expect } from './fixtures';

test.describe('admin applications', () => {
  test('edits a forward auth app from a row and persists explicit role and path changes', async ({ adminPage, appURL }) => {
    await adminPage.goto(`${appURL}/admin/applications`);

    await adminPage.getByRole('button', { name: /add application/i }).click();
    const modal = adminPage.getByRole('dialog');
    await modal.getByLabel('Name', { exact: true }).fill('E2E App');
    await expect(modal.getByLabel('Slug')).toHaveValue('e2e-app');
    await modal.getByLabel('Slug').fill('e2e-custom');
    await modal.getByLabel('Name', { exact: true }).fill('New E2E App');
    await expect(modal.getByLabel('Slug')).toHaveValue('e2e-custom');
    await modal.getByLabel('Hostname or regex').fill('e2e.example.com');
    await modal.getByLabel('Path prefix').fill('/admin');
    await modal.getByRole('button', { name: /create application/i }).click();

    const row = adminPage.locator('tr', { hasText: 'E2E App' });
    await expect(row).toBeVisible();
    await expect(row.getByRole('button', { name: /^(Edit|Config)$/ })).toHaveCount(0);
    await expect(adminPage.getByRole('columnheader', { name: 'Actions' })).toHaveCount(0);

    await row.getByText('e2e-custom').click();
    await expect(modal.getByRole('textbox', { name: 'Slug' })).toHaveCount(0);
    await modal.getByLabel('Path prefix').clear();
    const policy = modal.getByLabel('Who can sign in');
    await policy.selectOption({ label: 'Require a role' });
    const save = modal.getByRole('button', { name: 'Save changes' });
    await expect(save).toBeDisabled();
    const picker = modal.getByRole('combobox', { name: 'Find a role' });
    await picker.fill('admin');
    await picker.press('ArrowDown');
    await picker.press('Enter');
    await expect(modal.getByRole('list', { name: 'Selected roles' })).toContainText('admin');
    await policy.selectOption({ label: 'Any signed-in user' });
    await policy.selectOption({ label: 'Require a role' });
    await expect(save).toBeEnabled();
    await save.click();
    await expect(row.getByText('admin', { exact: true })).toBeVisible();

    await adminPage.reload();
    await row.getByRole('button', { name: 'New E2E App' }).click();
    await expect(modal.getByLabel('Path prefix')).toHaveValue('');
    await expect(modal.getByRole('button', { name: 'Remove admin' })).toBeVisible();
    await picker.click();
    await picker.press('Escape');
    await expect(modal).toBeVisible();
    await modal.getByRole('button', { name: 'Delete' }).click();
    const confirm = adminPage.getByRole('dialog', { name: 'Delete application' });
    await confirm.getByRole('button', { name: 'Delete application' }).click();
    await expect(row).toHaveCount(0);
  });

  test('shows an OIDC secret once and retains the draft when the server rejects an edit', async ({ adminPage: page, appURL }) => {
    await page.goto(`${appURL}/admin/applications`);
    await page.getByRole('button', { name: 'Add application' }).click();
    const dialog = page.getByRole('dialog');
    await dialog.getByLabel('Name', { exact: true }).fill('Test client');
    await dialog.getByLabel('Type').selectOption('oidc');
    const signing = dialog.getByLabel('ID token signing algorithm');
    await expect(signing).toHaveValue('false');
    await signing.selectOption({ label: 'ES256 (P-256)' });
    const redirects = dialog.getByLabel('Redirect URIs (one per line)');
    await redirects.fill('https://client.example.com/auth');
    await dialog.getByRole('button', { name: 'Create application' }).click();
    await expect(dialog.getByRole('button', { name: 'Copy client secret' })).toBeVisible();
    await expect(dialog).toContainText('id_token_signed_response_alg = ES256');
    await page.keyboard.press('Escape');

    await page.getByRole('button', { name: 'Test client', exact: true }).press('Enter');
    await dialog.getByLabel('Name', { exact: true }).fill('New client name');
    await redirects.fill('https://client.example.com/callback#fragment');
    await dialog.getByRole('button', { name: 'Config', exact: true }).press('Enter');
    await expect(dialog).toContainText('https://client.example.com/auth');
    await expect(dialog).not.toContainText('callback#fragment');
    await expect(dialog.getByRole('button', { name: 'Copy client secret' })).toHaveCount(0);
    await page.keyboard.press('Escape');
    await expect(redirects).toHaveValue('https://client.example.com/callback#fragment');
    const save = dialog.getByRole('button', { name: 'Save changes' });
    await save.click();
    await expect(dialog.getByRole('alert')).toContainText('fragment');
    await expect(dialog.getByLabel('Name', { exact: true })).toHaveValue('New client name');
    const uris = 'https://client.example.com/callback\nhttps://second.example.com/callback';
    await redirects.fill(uris);
    await save.click();
    await page.getByRole('button', { name: 'New client name' }).click();
    await expect(redirects).toHaveValue(uris);
    await expect(dialog).toContainText('Confidential OIDC client');
    await expect(signing).toHaveValue('true');
    await signing.selectOption({ label: 'EdDSA (Ed25519, default)' });
    await save.click();
    await expect(dialog).toHaveCount(0);
    await page.reload();
    await page.getByRole('button', { name: 'New client name' }).click();
    await dialog.getByRole('button', { name: 'Config', exact: true }).click();
    await expect(dialog).toContainText('id_token_signed_response_alg = EdDSA');
  });

  test('retries failed role loading before enabling the editor', async ({ adminPage: page, appURL }) => {
    await page.route('**/api/roles', route => route.fulfill({ status: 503 }), { times: 1 });
    await page.goto(`${appURL}/admin/applications`);
    await expect(page.getByRole('alert')).toContainText('Could not load applications and roles');
    const add = page.getByRole('button', { name: 'Add application' });
    await expect(add).toBeDisabled();
    await page.getByRole('button', { name: 'Try again' }).click();
    await expect(add).toBeEnabled();
  });

  test('shows Caddy config snippet', async ({ adminPage, appURL }) => {
    await adminPage.goto(`${appURL}/admin/applications`);

    // Create an app first.
    await adminPage.getByRole('button', { name: /add application/i }).click();
    const createModal = adminPage.getByRole('dialog');
    await createModal.getByLabel('Name', { exact: true }).fill('Config App');
    await createModal.getByLabel('Slug').fill('config-app');
    await createModal.getByLabel('Hostname or regex').fill('^config\\.example\\.com$');
    await createModal.getByRole('button', { name: /create application/i }).click();

    const opener = adminPage.getByRole('button', { name: 'Config App', exact: true });
    await opener.click();
    await adminPage.getByRole('dialog').getByRole('button', { name: 'Config', exact: true }).click();

    const snippet = adminPage.getByRole('dialog');
    await expect(snippet).toContainText('forward_auth');
    await expect(snippet).toContainText('/api/auth/verify');
    await expect(snippet).toContainText('config.example.com');
    await expect(snippet).toContainText('AUTHERE_INTERNAL_HOST:3000');
    await expect(snippet).toContainText('header_up X-Authere-Target-Host {http.request.host}');
    await snippet.getByRole('button', { name: 'Close', exact: true }).first().click();
    await expect(snippet).toHaveCount(0);
    await expect(opener).toBeFocused();
  });
});
