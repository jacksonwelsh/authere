import { test, expect } from './fixtures';
import { createUser } from './helpers/api';
import { TEST_SSH_LOOKUP_TOKEN } from './helpers/server';

const ed25519 = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIL08DqMihGzb4vG20AMRwZbmLSmZfsM5NlYuG7aPM2VK';
const ecdsa = 'ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBKx1ZBZj7Drkh+wgX9oIhQ/B2e+Cj+aXM9LWgIdZ3sfScfAt+r35ufUiakNd9yFlaiJXlCfKXy9tBAQXWLuqgYg=';

test('register multiple SSH keys and serve only current keys to a trusted host', async ({
  adminRequest, appURL, page, request,
}) => {
  const user = await createUser(adminRequest, appURL, {
    username: 'KeyOwner', name: 'Key Owner', email: 'keys@example.com', password: 'Initial-Password-1!',
  });
  const lookup = `${appURL}/api/ssh/authorized-keys/keyowner?user_id=${user.id}`;
  const headers = { Authorization: `Bearer ${TEST_SSH_LOOKUP_TOKEN}` };
  const mine = `${appURL}/api/me/ssh-keys`;
  expect((await request.get(mine)).status()).toBe(401);
  expect((await request.post(mine, { headers, data: { name: 'Laptop', public_key: ed25519 } })).status()).toBe(401);
  expect((await request.get(lookup)).status()).toBe(401);
  expect((await adminRequest.get(lookup)).status()).toBe(401);

  await page.goto(`${appURL}/login`);
  await page.getByLabel('Username').fill(user.username);
  await page.getByLabel('Password').fill('Initial-Password-1!');
  await page.getByRole('button', { name: /^sign in$/i }).click();
  await expect(page).toHaveURL(/\/account/);
  await page.goto(`${appURL}/credentials`);
  expect(await page.evaluate(async url => (await fetch(url)).status, lookup)).toBe(401);

  const section = page.getByRole('region', { name: 'SSH public keys' });
  const modal = page.getByRole('dialog');
  const add = section.getByRole('button', { name: 'Add SSH key' });
  const save = modal.getByRole('button', { name: 'Save key' });
  const key = modal.getByLabel('Public key');
  await add.click();
  await modal.getByLabel('Key name').fill('Laptop');
  await key.fill('-----BEGIN OPENSSH PRIVATE KEY-----');
  await expect(save).toBeDisabled();
  await key.fill(`${ed25519} private-comment@example.com\n`);
  await save.click();
  await expect(section).toContainText('SHA256:erPCcQ8bLSiy8HdZOi7uh32j+RZ5Ny7YPD7dXpMNVaE');

  await add.click();
  await modal.getByLabel('Key name').fill('Desktop');
  await key.fill(ed25519);
  await save.click();
  await expect(modal.getByRole('alert')).toContainText('already registered');
  await key.fill(ecdsa);
  await save.click();
  await expect(section.getByRole('listitem')).toHaveCount(2);
  await page.reload();
  await expect(section.getByRole('listitem')).toHaveCount(2);

  const response = await request.get(lookup, { headers });
  expect(response.status()).toBe(200);
  expect(response.headers()['cache-control']).toBe('no-store');
  expect(response.headers()['content-type']).toContain('text/plain');
  expect(await response.text()).toBe(`${ecdsa}\n${ed25519}\n`);
  const unpinned = `${appURL}/api/ssh/authorized-keys/KeyOwner`;
  expect(await (await request.get(unpinned, { headers })).text()).toBe(`${ecdsa}\n${ed25519}\n`);
  expect((await request.get(`${unpinned}?user_id=invalid`, { headers })).status()).toBe(400);
  expect(await (await request.get(`${appURL}/api/ssh/authorized-keys/unknown`, { headers })).text()).toBe('');

  const laptop = section.getByRole('listitem').filter({ hasText: 'Laptop' });
  await laptop.getByRole('button', { name: 'Remove' }).click();
  await modal.getByRole('button', { name: 'Remove SSH key' }).click();
  await expect(laptop).toHaveCount(0);
  expect(await (await request.get(lookup, { headers })).text()).toBe(`${ecdsa}\n`);
});

test('SSH admin maps a local account, applies roles and manages one-time tokens', async ({
  adminPage: page, adminRequest, request, appURL,
}) => {
  const password = 'Initial-Password-2!';
  const user = await createUser(adminRequest, appURL, {
    username: 'Builder', name: 'Build User', email: 'builder@example.com', password,
  });
  const login = await request.post(`${appURL}/api/login`, {
    data: { username: user.username, password }, failOnStatusCode: true,
  });
  const headers = { Authorization: `Bearer ${(await login.json()).access_token}` };
  await request.post(`${appURL}/api/me/ssh-keys`, {
    headers, data: { name: 'Laptop', public_key: ed25519 }, failOnStatusCode: true,
  });
  const offer = (token: string, username = 'deploy') => request.post(`${appURL}/api/ssh/authorize`, {
    headers: { Authorization: `Bearer ${token}` }, data: { username, public_key: ed25519 },
  });
  await page.goto(`${appURL}/admin/applications`);
  await page.getByRole('button', { name: 'Add application' }).click();
  const modal = page.getByRole('dialog');
  const button = (name: string) => modal.getByRole('button', { name, exact: true });
  await modal.getByLabel('Name', { exact: true }).fill('Build host');
  await modal.getByLabel('Slug').fill('build-host');
  await modal.getByLabel('Type').selectOption('ssh');
  await modal.getByLabel('Who can sign in').selectOption({ label: 'Require a role' });
  await modal.getByLabel('Find a role').click();
  await modal.getByRole('option', { name: 'admin', exact: true }).click();
  await button('Create application').click();
  const tokenField = modal.locator('code').filter({ hasText: /^[a-f0-9]{64}$/ });
  const first = await tokenField.innerText();
  await expect(modal).toContainText('No mappings yet');
  const apps = await adminRequest.get('/api/applications');
  const list = await apps.json();
  const host = list.find((app: { slug: string }) => app.slug === 'build-host');
  expect(JSON.stringify(list)).not.toContain(first);
  const config = `/api/applications/${host.id}/ssh`;
  expect((await request.post(`${appURL}${config}/token`, { headers })).status()).toBe(403);
  expect((await request.post(`${appURL}${config}/mappings`, {
    headers, data: { user_id: user.id, account: 'root' },
  })).status()).toBe(403);
  await modal.getByLabel('Authere user').selectOption(user.id);
  await modal.getByLabel('Local account').fill('deploy');
  await button('Add mapping').click();
  await expect(modal).toContainText('Builder → deploy');
  expect((await offer(first)).status()).toBe(403);
  await button('Close').last().click();

  // A policy configured by name through the API must still be editable.
  await adminRequest.put(`/api/applications/${host.id}`, {
    data: { required_roles: ['admin'] }, failOnStatusCode: true,
  });
  await page.reload();
  const row = page.getByRole('row').filter({ hasText: 'Build host' });
  const edit = row.getByRole('button', { name: 'Build host' });
  await edit.click();
  await button('Remove admin').click();
  await expect(button('Save changes')).toBeDisabled();
  await modal.getByLabel('Who can sign in').selectOption({ label: 'Any mapped user' });
  await button('Save changes').click();
  await expect(modal).toHaveCount(0);
  expect((await offer(first, 'Builder')).status()).toBe(403);
  expect((await offer(first, 'root')).status()).toBe(403);
  const allowed = await offer(first);
  expect(allowed.status()).toBe(200);
  expect((await allowed.json()).user_id).toBe(user.id);

  await edit.click();
  await button('Config').click();
  await expect(modal).toContainText('Builder → deploy');
  await expect(tokenField).toHaveCount(0);
  await button('Rotate token').click();
  await button('Confirm new token').click();
  const second = await tokenField.innerText();
  expect(second).not.toBe(first);
  expect((await offer(first)).status()).toBe(401);
  expect((await offer(second)).status()).toBe(200);
  await button('Remove').click();
  await button('Remove mapping').click();
  await expect(modal).toContainText('No mappings yet');
  expect((await offer(second)).status()).toBe(403);
  await button('Revoke token').click();
  await button('Confirm revocation').click();
  await expect(modal).toContainText('No active token');
  await expect(tokenField).toHaveCount(0);
  expect((await offer(second)).status()).toBe(401);
  await button('Generate token').click();
  await button('Confirm new token').click();
  const third = await tokenField.innerText();
  expect((await offer(third)).status()).toBe(403);
  await button('Back').click();
  await button('Config').click();
  await expect(button('Rotate token')).toBeVisible();
  await expect(tokenField).toHaveCount(0);
  await button('Back').click();
  await button('Delete').click();
  await page.getByRole('dialog', { name: 'Delete application' }).getByRole('button', { name: 'Delete application' }).click();
  await expect(row).toHaveCount(0);
  expect((await offer(third)).status()).toBe(401);
});

test('automatic mapping needs a host check and stays revoked after removal', async ({
  adminPage: page, adminRequest, request, appURL,
}) => {
  const user = await createUser(adminRequest, appURL, {
    username: 'Uploader', name: 'Uploader', email: 'uploader@example.org', password: 'Initial-Password-2!',
  });
  const login = await request.post(`${appURL}/api/login`, {
    data: { username: user.username, password: 'Initial-Password-2!' }, failOnStatusCode: true,
  });
  const headers = { Authorization: `Bearer ${(await login.json()).access_token}` };
  await request.post(`${appURL}/api/me/ssh-keys`, {
    headers, data: { name: 'Laptop', public_key: ed25519 }, failOnStatusCode: true,
  });
  const host = await (await adminRequest.post('/api/applications', {
    data: { app_type: 'ssh', slug: 'sftp', name: 'Uploads' }, failOnStatusCode: true,
  })).json();
  const config = `/api/applications/${host.id}/ssh`;
  expect((await request.put(appURL + config, { headers, data: { auto_mapping: 'sftp' } })).status()).toBe(403);
  const offer = async (auto_mapping?: string) => (await request.post(`${appURL}/api/ssh/authorize`, {
    headers: { Authorization: `Bearer ${host.ssh_token}` },
    data: { username: user.username, public_key: ed25519, auto_mapping },
  })).status();
  await page.goto(`${appURL}/admin/applications`);
  const modal = page.getByRole('dialog');
  async function openConfig() {
    await page.getByRole('button', { name: 'Uploads', exact: true }).click();
    await modal.getByRole('button', { name: 'Config', exact: true }).click();
  }
  await openConfig();
  const mode = modal.getByLabel('Automatic mapping');
  await expect(mode).toHaveValue('off');
  expect(await offer('sftp_vacant')).toBe(403);
  await mode.selectOption('sftp');
  await modal.getByRole('button', { name: 'Save mapping policy' }).click();
  await expect(modal).toContainText('Eligible accounts');
  expect(await offer('sftp_existing')).toBe(403);
  expect(await offer('sftp_vacant')).toBe(200);
  expect(await offer()).toBe(403);
  await modal.getByRole('button', { name: 'Close' }).last().click();
  await openConfig();
  await expect(mode).toHaveValue('sftp');
  await expect(modal).toContainText('Uploader → Uploader · Automatic');
  await modal.getByRole('button', { name: 'Remove', exact: true }).click();
  await modal.getByRole('button', { name: 'Remove mapping' }).click();
  await expect(modal).toContainText('No mappings yet');
  expect(await offer('sftp_vacant')).toBe(403);
});
