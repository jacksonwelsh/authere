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
