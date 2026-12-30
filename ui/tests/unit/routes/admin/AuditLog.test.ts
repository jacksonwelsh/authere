import { afterEach, describe, it, expect } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/svelte';
import userEvent from '@testing-library/user-event';
import { http, HttpResponse } from 'msw';
import { server } from '../../msw/server';
import AuditLog from '../../../../src/routes/admin/AuditLog.svelte';
import { mkAuditEntry } from '../../msw/factories';

/**
 * Simulate the paginated `/api/audit` endpoint. `entries` is the full dataset;
 * the handler slices based on the limit/offset query params and echoes the
 * filters the client sent via a spy so tests can assert against them.
 */
function paged(
  entries: ReturnType<typeof mkAuditEntry>[],
  spy?: { last?: Record<string, string> },
) {
  return http.get('/api/audit', ({ request }) => {
    const url = new URL(request.url);
    const offset = Number(url.searchParams.get('offset') ?? '0');
    const limit = Number(url.searchParams.get('limit') ?? '50');
    if (spy) {
      spy.last = Object.fromEntries(url.searchParams.entries());
    }
    return HttpResponse.json({
      entries: entries.slice(offset, offset + limit),
      total: entries.length,
    });
  });
}

function eventTypesHandler(types: string[] = ['login_success', 'login_failed', 'admin_update_user']) {
  return http.get('/api/audit/event-types', () => HttpResponse.json(types));
}

/**
 * Find the body of the data table. Scoping lookups to the table avoids false
 * hits on option text in the filter dropdown (which contains every event name).
 */
function tableBody(): HTMLElement {
  const table = screen.getByRole('table');
  // Grab the first `tbody`; the DOM only contains one in this component.
  const body = table.querySelector('tbody');
  if (!body) throw new Error('tbody not found');
  return body as HTMLElement;
}

describe('admin AuditLog', () => {
  afterEach(() => history.replaceState(null, '', '/admin/audit'));

  it('applies a linked user on the first request and removes it when cleared', async () => {
    history.replaceState(null, '', '/admin/audit?user_id=alice-id');
    const spy: { last?: Record<string, string> } = {};
    server.use(eventTypesHandler(), paged([], spy));
    render(AuditLog);
    await waitFor(() => expect(spy.last?.user_id).toBe('alice-id'));
    expect(screen.getByLabelText('User ID')).toHaveValue('alice-id');
    await userEvent.click(screen.getByRole('button', { name: 'Clear' }));
    await waitFor(() => expect(spy.last?.user_id).toBeUndefined());
    expect(location.search).toBe('');
  });

  it('does not present old rows or exports as results of a failed filter', async () => {
    server.use(eventTypesHandler(), paged([mkAuditEntry({ username: 'alex' })]));
    render(AuditLog);
    await screen.findByText('alex');
    server.use(http.get('/api/audit', () => HttpResponse.error()));
    await userEvent.type(screen.getByLabelText('User ID'), 'bad-id');
    await userEvent.click(screen.getByRole('button', { name: /apply/i }));
    expect(await screen.findByRole('alert')).toHaveTextContent(/could not load events/i);
    expect(screen.queryByText('alex')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: /CSV/ })).toBeDisabled();
  });

  it('highlights failures, denials and rejections without flagging routine admin events', async () => {
    server.use(
      eventTypesHandler(),
      paged([
        mkAuditEntry({ id: 'a', event_type: 'login_success' }),
        mkAuditEntry({ id: 'b', event_type: 'login_failed' }),
        mkAuditEntry({ id: 'c', event_type: 'admin_update_user', username: 'alice' }),
        mkAuditEntry({ id: 'd', event_type: 'ssh_authorization_denied' }),
        mkAuditEntry({ id: 'e', event_type: 'ldap_bind_rejected_mfa_required' }),
      ]),
    );
    render(AuditLog);

    await screen.findByRole('table');
    const body = within(tableBody());
    expect(body.getAllByRole('row')).toHaveLength(5);
    for (const type of ['login_failed', 'ssh_authorization_denied', 'ldap_bind_rejected_mfa_required']) {
      expect(body.getByText(type)).toHaveClass('au-danger');
    }
    for (const type of ['login_success', 'admin_update_user']) {
      const event = body.getByText(type);
      expect(event).toHaveClass('au-code-sm');
      expect(event).not.toHaveClass('au-danger');
      expect(event).not.toHaveClass('au-warning');
    }
  });

  it('shows the total event count in the header', async () => {
    server.use(
      eventTypesHandler(),
      paged(Array.from({ length: 3 }, (_, i) => mkAuditEntry({ id: `e${i}` }))),
    );
    render(AuditLog);

    expect(await screen.findByText(/3 events/)).toBeInTheDocument();
  });

  it('shows pagination controls when results exceed the page size', async () => {
    const entries = Array.from({ length: 120 }, (_, i) =>
      mkAuditEntry({ id: `e${i}`, event_type: 'login_success' }),
    );
    server.use(eventTypesHandler(), paged(entries));
    render(AuditLog);

    await screen.findByText(/120 events/);
    expect(screen.getByRole('navigation', { name: /pagination/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /next/i })).toBeEnabled();
    expect(screen.getByRole('button', { name: /prev/i })).toBeDisabled();
  });

  it('hides pagination when a single page fits the result set', async () => {
    server.use(eventTypesHandler(), paged([mkAuditEntry({ id: 'only' })]));
    render(AuditLog);

    await waitFor(() => {
      expect(within(tableBody()).getByText('login_success')).toBeInTheDocument();
    });
    expect(screen.queryByRole('navigation', { name: /pagination/i })).not.toBeInTheDocument();
  });

  it('advances to the next page when Next is clicked', async () => {
    const entries = [
      ...Array.from({ length: 50 }, (_, i) =>
        mkAuditEntry({ id: `p1-${i}`, event_type: 'login_success' }),
      ),
      mkAuditEntry({ id: 'p2-marker', event_type: 'login_failed' }),
    ];
    server.use(eventTypesHandler(), paged(entries));
    render(AuditLog);

    await screen.findByRole('button', { name: /next/i });
    await userEvent.click(screen.getByRole('button', { name: /next/i }));

    // Second page has exactly one row — the login_failed marker — so scoping
    // to tbody finds it unambiguously.
    await waitFor(() => {
      expect(within(tableBody()).getByText('login_failed')).toBeInTheDocument();
    });
  });

  it('opens the detail drawer for an actor and restores focus on Escape', async () => {
    server.use(
      eventTypesHandler(),
      paged([
        mkAuditEntry({
          id: 'evt1',
          event_type: 'admin_update_user',
          actor_id: 'actor-id',
          actor_username: 'e2e_admin',
          username: 'alice',
        }),
      ]),
    );
    render(AuditLog);

    const opener = await screen.findByRole('button', { name: 'View admin_update_user details' });
    await userEvent.click(opener);
    const dialog = await screen.findByRole('dialog', { name: 'Event details' });
    expect(within(dialog).getByText('Target user')).toBeInTheDocument();
    expect(within(dialog).getByText('Acting admin')).toBeInTheDocument();
    expect(within(dialog).getByText('admin_update_user')).toHaveClass('au-code-sm');
    await userEvent.keyboard('{Escape}');
    expect(dialog).not.toBeInTheDocument();
    expect(opener).toHaveFocus();
  });

  it('does not open the detail drawer for rows without an actor', async () => {
    server.use(
      eventTypesHandler(),
      paged([
        mkAuditEntry({
          id: 'evt2',
          event_type: 'login_success',
          actor_id: null,
          username: 'alice',
        }),
      ]),
    );
    render(AuditLog);

    await waitFor(() => {
      expect(within(tableBody()).getByText('login_success')).toBeInTheDocument();
    });
    await userEvent.click(within(tableBody()).getByText('login_success'));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('applies an event type filter when Apply is clicked', async () => {
    const spy: { last?: Record<string, string> } = {};
    server.use(
      eventTypesHandler(['login_success', 'login_failed']),
      paged([mkAuditEntry({ id: 'a' })], spy),
    );
    render(AuditLog);

    // Wait for the dropdown to be populated before interacting.
    await waitFor(() => {
      const select = screen.getByLabelText(/Event type/i) as HTMLSelectElement;
      expect(select.options.length).toBeGreaterThan(1);
    });

    const select = screen.getByLabelText(/Event type/i) as HTMLSelectElement;
    await userEvent.selectOptions(select, 'login_failed');
    await userEvent.click(screen.getByRole('button', { name: /apply/i }));

    await waitFor(() => expect(spy.last?.event_type).toBe('login_failed'));
    // Pagination resets to page 0.
    expect(spy.last?.offset).toBe('0');
  });

  it('passes actor and user ID filters on Apply', async () => {
    const spy: { last?: Record<string, string> } = {};
    server.use(eventTypesHandler(), paged([], spy));
    render(AuditLog);

    await screen.findByText(/0 events/);
    await userEvent.type(screen.getByLabelText(/Actor ID/i), 'actor-uuid');
    await userEvent.type(screen.getByLabelText(/User ID/i), 'user-uuid');
    await userEvent.click(screen.getByRole('button', { name: /apply/i }));

    await waitFor(() => {
      expect(spy.last?.actor_id).toBe('actor-uuid');
      expect(spy.last?.user_id).toBe('user-uuid');
    });
  });

  it('clears all filters when Clear is clicked', async () => {
    const spy: { last?: Record<string, string> } = {};
    server.use(eventTypesHandler(), paged([mkAuditEntry({ id: 'a' })], spy));
    render(AuditLog);

    await screen.findByText(/1 event/);
    await userEvent.type(screen.getByLabelText(/Actor ID/i), 'actor-uuid');
    await userEvent.click(screen.getByRole('button', { name: /apply/i }));
    await waitFor(() => expect(spy.last?.actor_id).toBe('actor-uuid'));

    await userEvent.click(screen.getByRole('button', { name: /clear/i }));
    await waitFor(() => expect(spy.last?.actor_id).toBeUndefined());
  });
});
