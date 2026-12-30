import { duringWrite, prefetchable } from './prefetch';

// Typed API client — all calls go to the same origin (cookies handle auth)

export interface User {
  id: string;
  username: string;
  name: string;
  email: string;
  active?: boolean;
}

export interface Role {
  id: string;
  name: string;
  description: string | null;
}

export type AppType = 'forward_auth' | 'oidc' | 'ssh';

export interface Application {
  id: string;
  name: string;
  slug: string;
  app_type: AppType;
  host_pattern: string | null;
  path_prefix: string | null;
  required_roles: string[];
  enabled: boolean;
  oidc_client_id: string | null;
  oidc_redirect_uris: string[];
  oidc_post_logout_redirect_uris: string[];
  /** True for confidential (has client_secret) OIDC clients. Always false for forward_auth. */
  oidc_confidential: boolean;
  oidc_es256: boolean;
  created_at: number;
  updated_at: number;
}

/** Response shape for POST /api/applications: includes the one-time client_secret for OIDC. */
export interface CreateApplicationResponse extends Application {
  /** Only present on freshly-created confidential OIDC clients. Never shown again. */
  oidc_client_secret?: string;
  ssh_token?: string;
}

export type AutoMapping = 'off' | 'ssh' | 'sftp';

export interface SshMapping {
  source: 'manual' | 'ssh' | 'sftp';
  id: string;
  account: string;
  user_id: string;
}

export interface SshSettings {
  auto_mapping: AutoMapping;
  token_active: boolean;
  mappings: SshMapping[];
}

export interface AuditEntry {
  id: string;
  timestamp: number;
  event_type: string;
  user_id: string | null;
  actor_id: string | null;
  ip_address: string | null;
  user_agent: string | null;
  details: Record<string, unknown> | null;
  username: string | null;
  actor_username: string | null;
}

export interface TokenPair {
  access_token: string;
  refresh_token: string;
  expires_in: number;
  token_type: string;
}

export interface Me {
  user_id: string;
  username: string;
  name: string;
  email: string | null;
  roles: string[];
}

class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

let refreshing: Promise<boolean> | null = null;

async function tryRefresh(): Promise<boolean> {
  if (refreshing) return refreshing;
  refreshing = duringWrite(() => fetch('/api/auth/browser-refresh', {
    method: 'POST',
    credentials: 'same-origin',
  })).then(r => r.ok).catch(() => false).finally(() => { refreshing = null; });
  return refreshing;
}

// Auth-related endpoints must not go through the refresh/redirect dance on
// 401 — a 401 here *is* the meaningful answer (wrong password, expired
// refresh token, etc.), and auto-redirecting to /login would hide the UX.
function isAuthPath(path: string): boolean {
  return (
    path.startsWith('/api/auth/login') ||
    path === '/api/auth/reset-password' ||
    path.startsWith('/api/auth/passkeys/') ||
    path.startsWith('/api/auth/browser-refresh') ||
    path.startsWith('/api/auth/browser-logout') ||
    path.startsWith('/api/login')
  );
}

async function requestResponse(path: string, init?: RequestInit, retry = true): Promise<Response> {
  const res = await fetch(path, {
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', ...(init?.headers ?? {}) },
    ...init,
  });
  if (res.status === 401 && retry && !isAuthPath(path)) {
    const refreshed = await tryRefresh();
    if (refreshed) return requestResponse(path, init, false);
    window.location.href = `/login?redirect_uri=${encodeURIComponent(window.location.pathname + window.location.search)}`;
    return new Promise(() => {});
  }
  if (!res.ok) {
    const body = await res.text().catch(() => '');
    throw new ApiError(res.status, body || res.statusText);
  }
  return res;
}

async function json<T>(res: Response): Promise<T> {
  const text = await res.text();
  return text ? JSON.parse(text) : undefined as T;
}

function request<T>(path: string, init?: RequestInit): Promise<T> {
  const send = () => requestResponse(path, init).then(json<T>);
  return init?.method && init.method !== 'GET' ? duringWrite(send) : send();
}

// Only these explicit GETs can be prepared. Hover must never refresh a session
// or navigate away from what the user is doing, even on a 401.
function read<T>(path: string, decode: (res: Response) => Promise<T> = json<T>) {
  return prefetchable(path, async signal => {
    const init: RequestInit | undefined = signal ? { signal, priority: 'low', cache: 'no-store' } : undefined;
    return decode(await requestResponse(path, init, !signal));
  });
}

// Auth
export const login = (username: string, password: string, totp_code?: string) =>
  request<TokenPair>('/api/auth/login', {
    method: 'POST',
    body: JSON.stringify({ username, password, totp_code }),
  });

export const logout = () =>
  request<void>('/api/auth/browser-logout', { method: 'POST' });

export const getMe = read<Me>('/api/me');

// Users
export const getUsers = read<User[]>('/api/user');
export const getUser = (id: string) => request<User>(`/api/user/${id}`);
export const updateUser = (id: string, data: { name?: string; email?: string | null; username?: string }) =>
  request<User>(`/api/user/${id}`, { method: 'PATCH', body: JSON.stringify(data) });
export const updateMe = (data: { name?: string; email?: string | null; username?: string }) =>
  request<User>('/api/me', { method: 'PATCH', body: JSON.stringify(data) });
export const changeMyPassword = (data: { current_password: string; new_password: string }) =>
  request<void>('/api/me/password', { method: 'PATCH', body: JSON.stringify(data) });
export const adminChangePassword = (userId: string, data: { new_password: string }) =>
  request<void>(`/api/user/${userId}/password`, { method: 'PUT', body: JSON.stringify(data) });
export interface PasswordResetLink {
  url: string;
  expires_at: number;
}
export const createPasswordResetLink = (userId: string) =>
  request<PasswordResetLink>(`/api/user/${userId}/password-reset-link`, { method: 'POST' });
export const resetPassword = (token: string, newPassword: string) =>
  request<void>('/api/auth/reset-password', {
    method: 'POST',
    body: JSON.stringify({ token, new_password: newPassword }),
  });
export const createUser = (data: { username: string; name: string; email: string; password: string }) =>
  request<User>('/api/user', { method: 'POST', body: JSON.stringify(data) });

interface UserRole { user_id: string; role_id: string; role_name: string; }

export const getUserRoles = (userId: string) =>
  request<UserRole[]>(`/api/users/${userId}/roles`).then(rows =>
    rows.map(r => ({ id: r.role_id, name: r.role_name, description: null }) as Role)
  );
export const assignRole = (userId: string, roleId: string) =>
  request<void>(`/api/users/${userId}/roles`, {
    method: 'POST',
    body: JSON.stringify({ role_id: roleId }),
  });
export const removeRole = (userId: string, roleId: string) =>
  request<void>(`/api/users/${userId}/roles/${roleId}`, { method: 'DELETE' });

// Roles
export const getRoles = read<Role[]>('/api/roles');
export const createRole = (data: { name: string; description?: string }) =>
  request<Role>('/api/roles', { method: 'POST', body: JSON.stringify(data) });
export const deleteRole = (id: string) =>
  request<void>(`/api/roles/${id}`, { method: 'DELETE' });

// Applications
export const getApplications = read<Application[]>('/api/applications');
export const getApplication = (id: string) => request<Application>(`/api/applications/${id}`);
export const createApplication = (data: Partial<Application> & { oidc_confidential?: boolean }) =>
  request<CreateApplicationResponse>('/api/applications', {
    method: 'POST',
    body: JSON.stringify(data),
  });
export const updateApplication = (id: string, data: Partial<Application>) =>
  request<Application>(`/api/applications/${id}`, { method: 'PUT', body: JSON.stringify(data) });
const sshUrl = (id: string) => `/api/applications/${id}/ssh`;
export const getSshSettings = (id: string) => request<SshSettings>(sshUrl(id));
export const setSshPolicy = (id: string, auto_mapping: AutoMapping) =>
  request<void>(sshUrl(id), { method: 'PUT', body: JSON.stringify({ auto_mapping }) });
export const rotateSshToken = (id: string) =>
  request<{ ssh_token: string }>(`${sshUrl(id)}/token`, { method: 'POST' });
export const revokeSshToken = (id: string) =>
  request<void>(`${sshUrl(id)}/token`, { method: 'DELETE' });
export const addSshMapping = (id: string, user_id: string, account: string) =>
  request<SshMapping>(`${sshUrl(id)}/mappings`, { method: 'POST', body: JSON.stringify({ user_id, account }) });
export const removeSshMapping = (id: string, mappingId: string) =>
  request<void>(`${sshUrl(id)}/mappings/${mappingId}`, { method: 'DELETE' });
export const deleteApplication = (id: string) =>
  request<void>(`/api/applications/${id}`, { method: 'DELETE' });

// Audit log
export interface AuditLogQuery {
  limit?: number;
  offset?: number;
  user_id?: string;
  actor_id?: string;
  event_type?: string[];
  /** Unix seconds */
  since?: number;
  /** Unix seconds */
  until?: number;
}

export interface AuditLogResponse {
  entries: AuditEntry[];
  total: number;
}

/**
 * Serialize an `AuditLogQuery` to URLSearchParams. Shared between the list
 * endpoint and the export endpoint so filter behavior stays identical.
 */
export function buildAuditQueryString(params: AuditLogQuery): URLSearchParams {
  const qs = new URLSearchParams();
  if (params.limit !== undefined) qs.set('limit', String(params.limit));
  if (params.offset !== undefined) qs.set('offset', String(params.offset));
  if (params.user_id) qs.set('user_id', params.user_id);
  if (params.actor_id) qs.set('actor_id', params.actor_id);
  if (params.event_type && params.event_type.length > 0) {
    qs.set('event_type', params.event_type.join(','));
  }
  if (params.since !== undefined) qs.set('since', String(params.since));
  if (params.until !== undefined) qs.set('until', String(params.until));
  return qs;
}

export const AUDIT_PAGE_SIZE = 50;
export const auditRead = (params: AuditLogQuery) =>
  read<AuditLogResponse>(`/api/audit?${buildAuditQueryString(params)}`);
export const getAuditLog = (params: AuditLogQuery = {}) => auditRead(params)();

export const getAuditEventTypes = read<string[]>('/api/audit/event-types');

/**
 * Trigger a browser download of the audit log export. Uses a hidden link
 * rather than `fetch(...)` + `Blob` so the browser streams the body straight
 * to disk — audit exports can be large (up to 50k rows on the server).
 */
export function downloadAuditExport(format: 'json' | 'csv', params: AuditLogQuery = {}) {
  const qs = buildAuditQueryString({ ...params, limit: undefined, offset: undefined });
  qs.set('format', format);
  const url = `/api/audit/export?${qs}`;
  const a = document.createElement('a');
  a.href = url;
  a.rel = 'noopener';
  document.body.appendChild(a);
  a.click();
  a.remove();
}

// Registration
export interface RegisterInput {
  username: string;
  name: string;
  email?: string;
  password: string;
  confirm_password: string;
  invite_code?: string;
}

export const registerUser = (data: RegisterInput) =>
  request<{ success: boolean; redirect_uri: string | null }>('/api/register', {
    method: 'POST',
    body: JSON.stringify(data),
  });

export const validateInvite = (code: string) =>
  request<{ valid: boolean }>(`/api/register/validate-invite?code=${encodeURIComponent(code)}`);

/** Send only the destination identifiers. Keep the original continuation,
 * including OIDC state, nonce and PKCE parameters, out of the name lookup. */
export async function lookupLoginApp(continuation: string): Promise<{ name: string } | null> {
  const url = new URL(continuation, window.location.origin);
  if (url.origin !== window.location.origin) return null;
  const params = url.searchParams;
  const target = params.get('redirect_uri');
  if (!target || params.getAll('redirect_uri').length !== 1) return null;

  const query = new URLSearchParams({ redirect_uri: target });
  let endpoint: string;
  if (url.pathname === '/oauth/authorize') {
    const clientId = params.get('client_id');
    if (!clientId || params.getAll('client_id').length !== 1) return null;
    query.set('client_id', clientId);
    endpoint = '/api/auth/oidc-app';
  } else if (url.pathname === '/api/auth/forward-redirect') {
    endpoint = '/api/auth/forward-app';
  } else {
    return null;
  }

  try {
    return await request<{ name: string }>(`${endpoint}?${query}`);
  } catch (err) {
    if (err instanceof ApiError && (err.status === 404 || err.status === 400)) return null;
    throw err;
  }
}

// Settings
export type LdapPasswordMode = 'primary_and_app' | 'app_only' | 'primary_only';

export interface LdapSettings {
  enabled: boolean;
  base_dn: string;
  bind_address: string;
  service_account_dn: string;
  service_password_set: boolean;
  password_mode: LdapPasswordMode;
}

export interface LdapSettingsInput {
  enabled?: boolean;
  base_dn?: string;
  bind_address?: string;
  password_mode?: LdapPasswordMode;
}

export interface Settings {
  open_registration: boolean;
  /** Browser session / refresh-token lifetime, in seconds. */
  session_expiry_seconds: number;
  ldap: LdapSettings;
}

export interface SettingsInput {
  open_registration?: boolean;
  session_expiry_seconds?: number;
  ldap?: LdapSettingsInput;
}

export const getSettings = read<Settings>('/api/settings');
export const updateSettings = (data: SettingsInput) =>
  request<Settings>('/api/settings', { method: 'PATCH', body: JSON.stringify(data) });
export const regenerateLdapBindPassword = () =>
  request<{ password: string }>('/api/settings/ldap/regenerate-bind-password', { method: 'POST' });

// App passwords
export interface AppPassword {
  id: string;
  user_id: string;
  name: string;
  created_at: number;
  last_used_at: number | null;
}

export interface CreateAppPasswordResponse {
  app_password: AppPassword;
  password: string;
}

export const listMyAppPasswords = read<{ items: AppPassword[]; mode: LdapPasswordMode | null }>(
  '/api/me/app-passwords', async response => {
    // The endpoint preserves its array body for older clients, even when the list is empty.
    const mode = response.headers.get('x-authere-ldap-password-mode');
    return {
      items: await response.json(),
      mode: mode === 'primary_and_app' || mode === 'app_only' || mode === 'primary_only' ? mode : null,
    };
  }
);

export const createMyAppPassword = (name: string) =>
  request<CreateAppPasswordResponse>('/api/me/app-passwords', {
    method: 'POST',
    body: JSON.stringify({ name }),
  });
export const deleteMyAppPassword = (id: string) =>
  request<void>(`/api/me/app-passwords/${id}`, { method: 'DELETE' });

export const listUserAppPasswords = (userId: string) =>
  request<AppPassword[]>(`/api/users/${userId}/app-passwords`);
export const deleteUserAppPassword = (userId: string, id: string) =>
  request<void>(`/api/users/${userId}/app-passwords/${id}`, { method: 'DELETE' });

// TOTP
export interface TotpStatus {
  enabled: boolean;
  pending: boolean;
}

export interface TotpEnrollResponse {
  secret: string;
  otpauth_uri: string;
}

export interface TotpActivateResponse {
  recovery_codes: string[];
}

export const getMyTotpStatus = read<TotpStatus>('/api/me/totp');
export const enrollMyTotp = () =>
  request<TotpEnrollResponse>('/api/me/totp/enroll', { method: 'POST' });
export const activateMyTotp = (code: string) =>
  request<TotpActivateResponse>('/api/me/totp/activate', {
    method: 'POST',
    body: JSON.stringify({ code }),
  });
export const disableMyTotp = (currentPassword: string) =>
  request<void>('/api/me/totp', {
    method: 'DELETE',
    body: JSON.stringify({ current_password: currentPassword }),
  });
export const adminDisableUserTotp = (userId: string) =>
  request<void>(`/api/user/${userId}/totp`, { method: 'DELETE' });

// Invitations
export interface Invitation {
  id: string;
  created_by: string;
  created_by_username: string | null;
  label: string | null;
  max_uses: number | null;
  uses: number;
  expires_at: number | null;
  created_at: number;
  status: 'active' | 'exhausted' | 'expired';
}

export const getInvitations = read<Invitation[]>('/api/invitations');
export const createInvitation = (data: { label?: string; max_uses?: number; expires_at?: number }) =>
  request<Omit<Invitation, 'created_by_username' | 'status'>>('/api/invitations', {
    method: 'POST', body: JSON.stringify(data),
  });
export const deleteInvitation = (id: string) =>
  request<void>(`/api/invitations/${id}`, { method: 'DELETE' });

// Admin actions
export const restartService = () =>
  request<void>('/api/admin/restart', { method: 'POST' });

export { ApiError };

export interface Passkey {
  id: string;
  name: string;
  created_at: number;
  last_used_at: number | null;
}

export const listMyPasskeys = read<Passkey[]>('/api/me/passkeys');
export const deleteMyPasskey = (id: string) =>
  request<void>(`/api/me/passkeys/${id}`, { method: 'DELETE' });

export interface SshKey {
  id: string;
  name: string;
  public_key: string;
  fingerprint: string;
  created_at: number;
}

export const listMySshKeys = read<SshKey[]>('/api/me/ssh-keys');
export const addMySshKey = (name: string, public_key: string) =>
  request<SshKey>('/api/me/ssh-keys', { method: 'POST', body: JSON.stringify({ name, public_key }) });
export const deleteMySshKey = (id: string) =>
  request<void>(`/api/me/ssh-keys/${id}`, { method: 'DELETE' });
