import { expect, it } from 'vitest';
import { render, screen, within } from '@testing-library/svelte';
import userEvent from '@testing-library/user-event';
import { http, HttpResponse } from 'msw';
import { server } from './msw/server';
import { mkMe } from './msw/factories';
import App from '../../src/App.svelte';

it('mounts the initial console page once and preserves its first request failure', async () => {
  let requests = 0;
  server.use(
    http.get('/api/applications', () => HttpResponse.json([])),
    http.get('/api/roles', () => {
      requests++;
      return requests === 1 ? new HttpResponse(null, { status: 503 }) : HttpResponse.json([]);
    }),
  );
  history.replaceState(null, '', '/admin/applications');
  render(App);
  expect(await screen.findByRole('alert')).toHaveTextContent('Could not load applications and roles');
  expect(requests).toBe(1);
  await userEvent.click(screen.getByRole('button', { name: 'Try again' }));
  expect(await screen.findByRole('region', { name: 'Applications' })).toBeVisible();
  expect(requests).toBe(2);
});

it('refreshes Account on entry and lets the user retry a failed profile request', async () => {
  const me = mkMe();
  let requests = 0;
  server.use(
    http.get('/api/me', () => {
      requests++;
      if (requests === 2) return new HttpResponse(null, { status: 503 });
      return HttpResponse.json(requests === 1 ? me : { ...me, username: 'renamed' });
    }),
    http.get('/api/roles', () => HttpResponse.json([])),
  );
  history.replaceState(null, '', '/admin/roles');
  render(App);
  const nav = within(await screen.findByRole('navigation', { name: 'Primary' }));
  await userEvent.click(nav.getByRole('link', { name: 'Account' }));
  expect(await screen.findByRole('alert')).toHaveTextContent('Could not load profile.');
  expect(screen.queryByLabelText('Username')).not.toBeInTheDocument();
  await userEvent.click(screen.getByRole('button', { name: 'Try again' }));
  expect(await screen.findByLabelText('Username')).toHaveValue('renamed');
  expect(nav.getByRole('link', { name: 'renamed' })).toBeVisible();
  expect(requests).toBe(3);
});
