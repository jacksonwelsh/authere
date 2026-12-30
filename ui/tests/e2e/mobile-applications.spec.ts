import { test, expect } from './fixtures';

test('changes application access by touch without losing the draft on cancel', async ({
  adminPage: page, adminRequest, appURL,
}) => {
  const created = await adminRequest.post('/api/applications', {
    data: { name: 'Photo archive', slug: 'mobile-photos', host_pattern: 'photos.example.com', required_roles: ['admin'] },
    failOnStatusCode: true,
  });
  const app = await created.json();
  await page.goto(`${appURL}/admin/applications`);
  const card = page.getByTestId(`card-${app.id}`);
  await expect(card).toBeVisible();
  await expect(card.getByTestId('action-menu-trigger')).toHaveCount(0);
  await card.getByText('photos.example.com').tap();
  const drawer = page.getByRole('dialog', { name: 'Edit application' });
  await drawer.getByRole('button', { name: 'Remove admin' }).tap();
  const save = drawer.getByRole('button', { name: 'Save changes' });
  await expect(save).toBeDisabled();
  await drawer.getByLabel('Find a role').tap();
  await drawer.getByRole('option', { name: 'user', exact: true }).tap();
  await drawer.getByRole('button', { name: 'Config', exact: true }).tap();
  const config = page.getByRole('dialog');
  await expect(config).toContainText('photos.example.com');
  await config.getByRole('button', { name: 'Back' }).tap();
  await expect(drawer.getByRole('button', { name: 'Remove user' })).toBeVisible();
  await drawer.getByRole('button', { name: 'Delete' }).tap();
  await page.getByRole('dialog', { name: 'Delete application' }).getByRole('button', { name: 'Cancel' }).tap();
  await expect(drawer.getByRole('button', { name: 'Remove user' })).toBeVisible();
  await expect(save).toBeInViewport();
  await save.tap();
  await expect(drawer).toHaveCount(0);
  await expect(card.getByText('user', { exact: true })).toBeVisible();
});
