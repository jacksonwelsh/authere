import { afterEach, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/svelte';
import App from '../../src/App.svelte';

const loadConsole = vi.hoisted(() => vi.fn(() => {
  throw new Error('Console chunk unavailable');
}));
vi.mock('../../src/routes/console', () => loadConsole());
afterEach(() => { loadConsole.mockClear(); });

it.each([
  ['/login', 'Sign in'],
  ['/register', 'Create account'],
  ['/reset-password', 'Reset password'],
])('renders %s without loading the console', async (path, name) => {
  history.replaceState(null, '', path);
  render(App);
  expect(screen.getByRole('heading', { name })).toBeVisible();
  await vi.dynamicImportSettled();
  expect(loadConsole).not.toHaveBeenCalled();
});

it('offers a reload instead of redirecting a signed-in user when the console fails to load', async () => {
  history.replaceState(null, '', '/account');
  render(App);
  expect(await screen.findByRole('alert')).toHaveTextContent('Could not load the console.');
  expect(screen.getByRole('button', { name: 'Reload' })).toBeVisible();
  expect(location.pathname).toBe('/account');
});
