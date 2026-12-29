import { describe, it, expect } from 'vitest';
import { render, screen, waitFor } from '@testing-library/svelte';
import userEvent from '@testing-library/user-event';
import { http, HttpResponse } from 'msw';
import { server } from '../msw/server';
import { waitForToast } from '../helpers/toasts';
import Credentials from '../../../src/routes/Credentials.svelte';
import { mkAppPassword } from '../msw/factories';
import type { LdapPasswordMode } from '../../../src/lib/api';

function mockAppPasswords(pws: ReturnType<typeof mkAppPassword>[] = [], mode: LdapPasswordMode = 'primary_and_app') {
  server.use(
    http.get('/api/me/app-passwords', () =>
      HttpResponse.json(pws, { headers: { 'x-authere-ldap-password-mode': mode } }),
    ),
  );
}

describe('Credentials — password change', () => {
  it('shows a length error when new password is under 12 chars', async () => {
    mockAppPasswords();
    render(Credentials);
    await userEvent.type(screen.getByLabelText('New password'), 'short');
    expect(await screen.findByText(/at least 12 characters/i)).toBeInTheDocument();
  });

  it('shows a mismatch error when confirmation differs', async () => {
    mockAppPasswords();
    render(Credentials);
    await userEvent.type(screen.getByLabelText('New password'), 'Passw0rd-abc!');
    await userEvent.type(screen.getByLabelText('Confirm new password'), 'Passw0rd-abc!x');
    expect(await screen.findByText(/passwords do not match/i)).toBeInTheDocument();
  });

  it('disables the change-password button until all three fields are valid', async () => {
    mockAppPasswords();
    render(Credentials);
    const btn = screen.getByRole('button', { name: /change password/i });
    expect(btn).toBeDisabled();
    await userEvent.type(screen.getByLabelText('Current password'), 'Current-1234');
    await userEvent.type(screen.getByLabelText('New password'), 'Passw0rd-abc!');
    await userEvent.type(screen.getByLabelText('Confirm new password'), 'Passw0rd-abc!');
    expect(btn).toBeEnabled();
  });

  it('shows a toast when current password is wrong (401)', async () => {
    mockAppPasswords();
    server.use(
      http.patch('/api/me/password', () => HttpResponse.text('', { status: 401 })),
    );
    render(Credentials);
    await userEvent.type(screen.getByLabelText('Current password'), 'Current-1234');
    await userEvent.type(screen.getByLabelText('New password'), 'Passw0rd-abc!');
    await userEvent.type(screen.getByLabelText('Confirm new password'), 'Passw0rd-abc!');
    await userEvent.click(screen.getByRole('button', { name: /change password/i }));
    await waitForToast(/current password is incorrect/i);
  });
});

function mockTotpStatus(status: { enabled: boolean; pending: boolean } = { enabled: false, pending: false }) {
  server.use(http.get('/api/me/totp', () => HttpResponse.json(status)));
}

describe('Credentials — TOTP', () => {
  it('distinguishes an unavailable authenticator status from a disabled authenticator', async () => {
    mockAppPasswords();
    server.use(http.get('/api/me/totp', () => HttpResponse.error()));
    render(Credentials);
    expect(await screen.findByRole('alert')).toHaveTextContent(/could not load authenticator status/i);
    expect(screen.queryByRole('button', { name: /add authenticator app/i })).not.toBeInTheDocument();
    mockTotpStatus({ enabled: true, pending: false });
    await userEvent.click(screen.getByRole('button', { name: /try again/i }));
    expect(await screen.findByRole('button', { name: /disable/i })).toBeVisible();
  });

  it('offers an Add button when TOTP is not enrolled', async () => {
    mockAppPasswords();
    mockTotpStatus();
    render(Credentials);
    expect(
      await screen.findByRole('button', { name: /add authenticator app/i }),
    ).toBeInTheDocument();
  });

  it('walks through enrollment: shows QR, activates, reveals recovery codes', async () => {
    mockAppPasswords();
    mockTotpStatus();
    server.use(
      http.post('/api/me/totp/enroll', () =>
        HttpResponse.json({
          secret: 'JBSWY3DPEHPK3PXP',
          otpauth_uri:
            'otpauth://totp/Authere:alice?secret=JBSWY3DPEHPK3PXP&issuer=Authere&algorithm=SHA1&digits=6&period=30',
        }),
      ),
      http.post('/api/me/totp/activate', () =>
        HttpResponse.json({ recovery_codes: ['ABCDE-FGHIJ', 'KLMNO-PQRST'] }),
      ),
    );

    render(Credentials);

    await userEvent.click(
      await screen.findByRole('button', { name: /add authenticator app/i }),
    );

    // QR code rendered inline as SVG.
    const qr = await screen.findByLabelText(/TOTP enrollment QR code/i);
    await waitFor(() => expect(qr.querySelector('svg')).toBeTruthy());

    // Manual-entry secret is revealed on demand.
    await userEvent.click(screen.getByText(/can't scan/i));
    expect(screen.getByText('JBSWY3DPEHPK3PXP')).toBeInTheDocument();

    const codeInput = screen.getByLabelText(/6-digit code/i);
    await userEvent.type(codeInput, '123456');
    await userEvent.click(screen.getByRole('button', { name: /verify and enable/i }));

    // Recovery codes reveal modal
    expect(await screen.findByRole('heading', { name: /save your recovery codes/i })).toBeInTheDocument();
    expect(screen.getByText('ABCDE-FGHIJ')).toBeInTheDocument();
    expect(screen.getByText('KLMNO-PQRST')).toBeInTheDocument();
  });

  it('blocks the activate button while the code is not six digits', async () => {
    mockAppPasswords();
    mockTotpStatus();
    server.use(
      http.post('/api/me/totp/enroll', () =>
        HttpResponse.json({
          secret: 'JBSWY3DPEHPK3PXP',
          otpauth_uri: 'otpauth://totp/Authere:alice?secret=JBSWY3DPEHPK3PXP&issuer=Authere',
        }),
      ),
    );
    render(Credentials);
    await userEvent.click(
      await screen.findByRole('button', { name: /add authenticator app/i }),
    );
    const verify = await screen.findByRole('button', { name: /verify and enable/i });
    expect(verify).toBeDisabled();
    await userEvent.type(screen.getByLabelText(/6-digit code/i), '123');
    expect(verify).toBeDisabled();
    await userEvent.type(screen.getByLabelText(/6-digit code/i), '456');
    expect(verify).toBeEnabled();
  });

  it('renders an Active state and a Disable button when TOTP is enabled', async () => {
    mockAppPasswords();
    mockTotpStatus({ enabled: true, pending: false });
    render(Credentials);
    expect(
      await screen.findByRole('button', { name: /disable/i }),
    ).toBeInTheDocument();
  });
});

describe('Credentials — app passwords', () => {
  it('shows a retry action instead of an empty list on a failed request', async () => {
    server.use(http.get('/api/me/app-passwords', () => HttpResponse.error()));
    render(Credentials);
    expect(await screen.findByRole('alert')).toHaveTextContent(/could not load app passwords/i);
    expect(screen.queryByText(/haven't created any app passwords/i)).not.toBeInTheDocument();
    mockAppPasswords([mkAppPassword({ name: 'Living room' })]);
    await userEvent.click(screen.getByRole('button', { name: /try again/i }));
    expect(await screen.findByText('Living room')).toBeVisible();
  });

  it('explains disabled creation while allowing existing passwords to be revoked', async () => {
    mockAppPasswords([mkAppPassword({ name: 'Living room' })], 'primary_only');
    render(Credentials);
    expect(await screen.findByText(/administrator has disabled app passwords/i)).toBeVisible();
    expect(screen.queryByRole('button', { name: /new app password/i })).not.toBeInTheDocument();
    expect(screen.getByText('Living room')).toBeVisible();
    expect(screen.getByRole('button', { name: 'Revoke' })).toBeVisible();
  });

  it('rechecks the policy if creation was disabled while the dialog was open', async () => {
    mockAppPasswords([], 'app_only');
    render(Credentials);
    expect(await screen.findByText(/LDAP apps require an app password/i)).toBeVisible();
    await userEvent.click(screen.getByRole('button', { name: /new app password/i }));
    await userEvent.type(screen.getByLabelText('Name'), 'Jellyfin');
    mockAppPasswords([], 'primary_only');
    server.use(http.post('/api/me/app-passwords', () => HttpResponse.text('Disabled', { status: 409 })));
    await userEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(await screen.findByText(/administrator has disabled app passwords/i)).toBeVisible();
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /new app password/i })).not.toBeInTheDocument();
  });

  it('does not assume creation is enabled when the policy is unavailable', async () => {
    server.use(http.get('/api/me/app-passwords', () => HttpResponse.json([])));
    render(Credentials);
    expect(await screen.findByRole('alert')).toHaveTextContent(/could not determine/i);
    expect(screen.queryByRole('button', { name: /new app password/i })).not.toBeInTheDocument();
    mockAppPasswords();
    await userEvent.click(screen.getByRole('button', { name: /try again/i }));
    expect(await screen.findByRole('button', { name: /new app password/i })).toBeVisible();
  });

  it('shows the app-passwords section and lists existing ones', async () => {
    mockAppPasswords([
      mkAppPassword({ name: 'Jellyfin' }),
      mkAppPassword({ name: 'Photo app' }),
    ]);
    render(Credentials);
    expect(await screen.findByRole('heading', { name: /app passwords/i })).toBeInTheDocument();
    expect(await screen.findByText('Jellyfin')).toBeInTheDocument();
    expect(await screen.findByText('Photo app')).toBeInTheDocument();
  });

  it('reveals the freshly-minted password in a one-time modal', async () => {
    mockAppPasswords();
    server.use(
      http.post('/api/me/app-passwords', async ({ request }) => {
        const body = (await request.json()) as { name: string };
        return HttpResponse.json({
          app_password: mkAppPassword({ name: body.name }),
          password: 'super-secret-abc123',
        });
      }),
    );
    render(Credentials);

    await userEvent.click(await screen.findByRole('button', { name: /new app password/i }));
    await userEvent.type(screen.getByLabelText('Name'), 'Jellyfin');
    await userEvent.click(screen.getByRole('button', { name: 'Create' }));

    expect(await screen.findByText('super-secret-abc123')).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: /app password created/i })).toBeInTheDocument();
  });
});
