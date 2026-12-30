import { test, expect } from './fixtures';

test.describe('mobile navigation', () => {
  test('drawer opens, navigates, and closes', async ({ adminPage, appURL }) => {
    await adminPage.goto(`${appURL}/admin`);

    // Desktop rail is hidden on mobile viewports; only the hamburger is visible.
    const menuBtn = adminPage.getByTestId('mobile-menu-button');
    await expect(menuBtn).toBeVisible();

    await menuBtn.click();

    const drawer = adminPage.getByTestId('mobile-nav-drawer');
    await expect(drawer).toBeVisible();
    await expect(menuBtn).toHaveAttribute('aria-expanded', 'true');

    await drawer.getByRole('link', { name: /invitations/i }).click();
    await expect(adminPage).toHaveURL(/\/admin\/invitations/);
    await expect(adminPage.getByTestId('mobile-nav-drawer')).toHaveCount(0);
    await expect(adminPage.getByRole('main')).toBeFocused();
  });

  test('drawer closes on backdrop click', async ({ adminPage, appURL }) => {
    await adminPage.goto(`${appURL}/admin`);
    await adminPage.getByTestId('mobile-menu-button').click();
    await expect(adminPage.getByTestId('mobile-nav-drawer')).toBeVisible();

    await adminPage.getByTestId('drawer-backdrop').click();
    await expect(adminPage.getByTestId('mobile-nav-drawer')).toHaveCount(0);
  });

  test('touch starts the roles read before the drawer link is activated', async ({ adminPage: page, appURL }) => {
    let reads = 0;
    page.on('request', request => {
      if (request.url() === `${appURL}/api/roles`) reads++;
    });
    await page.goto(`${appURL}/admin`);
    await page.getByTestId('mobile-menu-button').tap();
    const drawer = page.getByTestId('mobile-nav-drawer');
    const roles = drawer.getByRole('link', { name: 'Roles' });
    await roles.dispatchEvent('pointerdown', { pointerType: 'touch', isPrimary: true, button: 0 });
    await expect.poll(() => reads).toBe(1);
    await expect(page).toHaveURL(`${appURL}/admin`);
    await roles.tap();
    await expect(drawer).toHaveCount(0);
    await expect(page.getByRole('region', { name: 'Roles' })).toBeVisible();
    expect(reads).toBe(1);
  });
});
