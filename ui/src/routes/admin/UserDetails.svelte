<script lang="ts">
  import { onMount } from 'svelte';
  import {
    getRoles, getUserRoles, assignRole, removeRole, getAuditLog, updateUser,
    adminChangePassword, createPasswordResetLink, listUserAppPasswords, deleteUserAppPassword,
    type User, type Role, type AuditEntry, type PasswordResetLink, type AppPassword,
  } from '../../lib/api';
  import Badge from '../../lib/components/Badge.svelte';
  import Button from '../../lib/components/Button.svelte';
  import CopyId from '../../lib/components/CopyId.svelte';
  import Icon from '../../lib/components/Icon.svelte';
  import Input from '../../lib/components/Input.svelte';
  import Modal from '../../lib/components/Modal.svelte';
  import { toasts } from '../../lib/toast.svelte';

  let { user, onupdated, onclose }: {
    user: User;
    onupdated: (user: User) => void;
    onclose: () => void;
  } = $props();

  type Panel = 'overview' | 'edit' | 'roles' | 'password' | 'apps';
  let panel = $state<Panel>('overview');
  const titles = $derived({
    overview: 'User details',
    edit: 'Edit user',
    roles: `Roles — ${user.username}`,
    password: `Password — ${user.username}`,
    apps: `App passwords — ${user.username}`,
  });
  const initials = $derived(user.name.trim().split(/\s+/).slice(0, 2).map(part => Array.from(part)[0]).join('').toUpperCase());
  let roles = $state<Role[]>([]);
  let memberships = $state<Role[]>([]);
  let rolesFailed = $state(false);
  let loadingRoles = $state(true);
  let updatingRole = $state(false);
  let activity = $state<AuditEntry[]>([]);
  let activityFailed = $state(false);
  let loadingActivity = $state(true);
  let activityRequest = 0;
  const time = new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' });

  onMount(() => {
    void loadRoles();
    void loadActivity();
  });

  async function loadActivity() {
    const request = ++activityRequest;
    activityFailed = false;
    loadingActivity = true;
    try {
      const result = await getAuditLog({ user_id: user.id, limit: 4 });
      if (request === activityRequest) activity = result.entries;
    } catch {
      if (request === activityRequest) activityFailed = true;
    } finally {
      if (request === activityRequest) loadingActivity = false;
    }
  }

  async function loadRoles() {
    rolesFailed = false;
    loadingRoles = true;
    try {
      [roles, memberships] = await Promise.all([getRoles(), getUserRoles(user.id)]);
    } catch {
      rolesFailed = true;
    } finally {
      loadingRoles = false;
    }
  }

  async function toggleRole(role: Role, assigned: boolean) {
    if (updatingRole) return;
    updatingRole = true;
    try {
      if (assigned) {
        await removeRole(user.id, role.id);
        memberships = memberships.filter(r => r.id !== role.id);
      } else {
        await assignRole(user.id, role.id);
        memberships = [...memberships, role];
      }
      toasts.success(`${assigned ? 'Removed' : 'Assigned'} ${role.name}.`);
      void loadActivity();
    } catch (err) {
      toasts.error(err instanceof Error ? err.message : 'Failed to update roles.');
    } finally {
      updatingRole = false;
    }
  }

  function overview() {
    panel = 'overview';
    resetLink = null;
    adminNewPassword = adminConfirmPassword = '';
  }

  // Edit form
  let editName = $state('');
  let editEmail = $state('');
  let editUsername = $state('');
  let saving = $state(false);

  function openEdit() {
    panel = 'edit';
    editName = user.name;
    editEmail = user.email ?? '';
    editUsername = user.username;
  }

  async function handleEdit() {
    if (saving) return;
    saving = true;
    try {
      const updated = await updateUser(user.id, {
        name: editName,
        email: editEmail || null,
        username: editUsername,
      });
      onupdated(updated);
      if (panel === 'edit') overview();
      void loadActivity();
      toasts.success('User updated.');
    } catch (err: any) {
      toasts.error(`Failed to update user: ${err.message}`);
    } finally {
      saving = false;
    }
  }

  let adminNewPassword = $state('');
  let adminConfirmPassword = $state('');
  let changingPassword = $state(false);
  let generatingLink = $state(false);
  let resetLink = $state<PasswordResetLink | null>(null);

  async function generateLink() {
    if (generatingLink || changingPassword) return;
    generatingLink = true;
    try {
      const link = await createPasswordResetLink(user.id);
      void loadActivity();
      if (panel === 'password') {
        resetLink = link;
        adminNewPassword = adminConfirmPassword = '';
      }
    } catch {
      toasts.error('Could not generate a password reset link.');
    } finally {
      generatingLink = false;
    }
  }

  async function copyLink() {
    if (!resetLink) return;
    try {
      await navigator.clipboard.writeText(resetLink.url);
      toasts.success('Reset link copied.');
    } catch {
      toasts.error('Select the link and copy it manually.');
    }
  }

  const adminPasswordLengthError = $derived(
    adminNewPassword.length > 0 && adminNewPassword.length < 12
      ? 'Password must be at least 12 characters'
      : ''
  );
  const adminPasswordConfirmError = $derived(
    adminConfirmPassword.length > 0 && adminNewPassword !== adminConfirmPassword
      ? 'Passwords do not match'
      : ''
  );
  const canChangePassword = $derived(
    !!adminNewPassword && !!adminConfirmPassword &&
    !adminPasswordLengthError && !adminPasswordConfirmError && !changingPassword && !generatingLink
  );

  async function handleChangePassword() {
    if (!canChangePassword) return;
    changingPassword = true;
    try {
      await adminChangePassword(user.id, { new_password: adminNewPassword });
      if (panel === 'password') overview();
      void loadActivity();
      toasts.success('Password changed and all sessions revoked.');
    } catch (err: any) {
      toasts.error(`Failed to change password: ${err.message}`);
    } finally {
      changingPassword = false;
    }
  }

  let appPasswords = $state<AppPassword[]>([]);
  let loadingAppPws = $state(false);
  let appPasswordsFailed = $state(false);
  let revokingId = $state<string | null>(null);

  async function openAppPasswords() {
    panel = 'apps';
    loadingAppPws = true;
    appPasswordsFailed = false;
    try {
      appPasswords = await listUserAppPasswords(user.id);
    } catch {
      appPasswordsFailed = true;
    } finally {
      loadingAppPws = false;
    }
  }

  async function handleRevokeAppPassword(id: string) {
    if (revokingId) return;
    revokingId = id;
    try {
      await deleteUserAppPassword(user.id, id);
      appPasswords = appPasswords.filter((p) => p.id !== id);
      void loadActivity();
      toasts.success('Revoked.');
    } catch (err: any) {
      toasts.error(`Failed to revoke: ${err.message}`);
    } finally {
      revokingId = null;
    }
  }

  function formatDate(ts: number | null) {
    if (!ts) return '—';
    return new Date(ts * 1000).toLocaleDateString();
  }

</script>

<Modal drawer width={436} title={titles[panel]} {onclose} onback={panel === 'overview' ? undefined : overview}>
  {#if panel === 'overview'}
    <div class="summary">
      <section aria-label="Profile">
        <div class="line">
          <div class="avatar" aria-hidden="true">{initials}</div>
          <div class="identity">
            <h3 class="au-h3">{user.name}</h3>
            <span class="au-code-sm au-fg-3">{user.username}</span>
          </div>
          <Button size="sm" disabled={saving} onclick={openEdit}><Icon name="pencil-simple" /> Edit</Button>
        </div>
        <dl class="profile au-small">
          <dt>Email</dt><dd>{user.email || '—'}</dd>
          <dt>User ID</dt><dd><CopyId id={user.id} /></dd>
        </dl>
      </section>

      <section aria-label="Roles">
        <div class="line">
          <h3 class="au-h4">Roles</h3>
          {#if !loadingRoles && !rolesFailed}
            <Button size="sm" onclick={() => panel = 'roles'}>Manage roles</Button>
          {/if}
        </div>
        {#if loadingRoles}
          <span class="au-small au-fg-3">Loading roles…</span>
        {:else if rolesFailed}
          <div class="line"><p role="alert" class="au-small">Could not load roles.</p>
            <Button size="sm" onclick={loadRoles}>Try again</Button></div>
        {:else if memberships.length}
          <div class="badges">
            {#each memberships as role (role.id)}
              <Badge>{role.name}</Badge>
            {/each}
          </div>
        {:else}
          <p class="au-small au-fg-3">No roles assigned.</p>
        {/if}
      </section>

      <section aria-label="Credentials">
        <h3 class="au-h4">Credentials</h3>
        <div class="actions">
          <button disabled={generatingLink || changingPassword} onclick={() => panel = 'password'}>
            <Icon name="key" /> Password <Icon name="caret-right" />
          </button>
          <button disabled={loadingAppPws || !!revokingId} onclick={openAppPasswords}>
            <Icon name="lock-key" /> App passwords <Icon name="caret-right" />
          </button>
        </div>
      </section>

      <section aria-label="Recent activity">
        <div class="line">
          <h3 class="au-h4">Recent activity</h3>
          <a class="au-small" href={`/admin/audit?user_id=${encodeURIComponent(user.id)}`}>View audit log <Icon name="caret-right" /></a>
        </div>
        {#if loadingActivity}
          <p class="au-small au-fg-3">Loading events…</p>
        {:else if activityFailed}
          <div class="line"><p class="au-small" role="alert">Could not load events.</p>
            <Button size="sm" onclick={loadActivity}>Try again</Button></div>
        {:else if activity.length}
          <ul class="events">
            {#each activity as event (event.id)}
              {@const date = new Date(event.timestamp * 1000)}
              <li class="line">
                <div>
                  <span class="event-label au-small">{event.event_type.replaceAll('_', ' ')}</span>
                  {#if event.actor_username}<p class="au-micro au-fg-4">by {event.actor_username}</p>{/if}
                </div>
                <time class="au-micro au-fg-3 au-tabular" datetime={date.toISOString()} title={date.toLocaleString()}>{time.format(date)}</time>
              </li>
            {/each}
          </ul>
        {:else}
          <p class="au-small au-fg-3">No events recorded.</p>
        {/if}
      </section>
    </div>
  {:else if panel === 'edit'}
    <form class="au-form" id="edit-user" onsubmit={(e) => { e.preventDefault(); handleEdit(); }}>
      <Input label="Full name" bind:value={editName} placeholder="Jane Smith" />
      <Input label="Username" bind:value={editUsername} placeholder="jane" />
      <Input label="Email" type="email" bind:value={editEmail} placeholder="jane@example.com" />
    </form>
  {:else if panel === 'roles'}
    <div class="roles-list">
      <p class="au-small au-fg-3">Changes take effect immediately.</p>
      {#each roles as role (role.id)}
        {@const assigned = memberships.some(r => r.id === role.id)}
        <button
          class="role-row"
          class:assigned
          aria-pressed={assigned}
          aria-disabled={updatingRole}
          onclick={() => toggleRole(role, assigned)}
        >
          <Icon name={assigned ? 'check-square' : 'square'} class="role-check" />
          <div class="role-info">
            <span class="au-small font-medium">{role.name}</span>
            {#if role.description}
              <span class="au-micro au-fg-4">{role.description}</span>
            {/if}
          </div>
        </button>
      {/each}
    </div>
  {:else if panel === 'apps'}
    {#if loadingAppPws}
      <p class="au-small au-fg-3">Loading…</p>
    {:else if appPasswordsFailed}
      <p class="au-small" role="alert">Could not load app passwords.</p>
      <Button onclick={openAppPasswords}>Try again</Button>
    {:else if appPasswords.length === 0}
      <p class="au-small au-fg-3">This user has not created any app passwords.</p>
    {:else}
      <ul class="app-pw-list">
        {#each appPasswords as p (p.id)}
          <li class="app-pw-row">
            <div class="app-pw-info">
              <span class="au-small font-medium">{p.name}</span>
              <span class="au-micro au-fg-3">
                Created {formatDate(p.created_at)} · Last used {formatDate(p.last_used_at)}
              </span>
            </div>
            <Button
              size="sm"
              variant="ghost"
              loading={revokingId === p.id}
              disabled={!!revokingId}
              onclick={() => handleRevokeAppPassword(p.id)}
            >
              Revoke
            </Button>
          </li>
        {/each}
      </ul>
    {/if}
    <p class="au-micro au-fg-4 admin-note">
      Only the account holder can create new app passwords. You can revoke from here.
    </p>
  {:else}
    {#if resetLink}
      <div class="au-form">
        <p class="au-small">
          Share this single-use link privately with {user.username}.
          It expires at {new Date(resetLink.expires_at * 1000).toLocaleTimeString()}.
        </p>
        <input class="reset-url au-code-sm" aria-label="Password reset link" readonly
          value={resetLink.url} onfocus={(event) => event.currentTarget.select()} />
        <p class="au-micro au-fg-3">You won’t be able to view this link again after closing.</p>
      </div>
    {:else}
      <div class="reset-option">
        <Button variant="primary" onclick={generateLink} loading={generatingLink}
          disabled={generatingLink || changingPassword}>
          <Icon name="link" /> Generate reset link
        </Button>
        <p class="au-small au-fg-3">
          Let the user choose a password. The link works once, expires in 30 minutes
          and replaces any previous link.
        </p>
      </div>
      <p class="au-small au-fg-2 direct-label">Or set a password directly</p>
      <form class="au-form" id="set-password" onsubmit={(e) => { e.preventDefault(); handleChangePassword(); }}>
        <Input
          label="New password"
          type="password"
          bind:value={adminNewPassword}
          autocomplete="new-password"
          placeholder="Min. 12 characters"
          error={adminPasswordLengthError}
        />
        <Input
          label="Confirm new password"
          type="password"
          bind:value={adminConfirmPassword}
          autocomplete="new-password"
          placeholder="••••••••••••"
          error={adminPasswordConfirmError}
        />
      </form>
    {/if}
  {/if}
  {#snippet actions()}
    {#if panel === 'edit'}
      <Button onclick={overview}>Cancel</Button>
      <Button type="submit" form="edit-user" variant="primary" loading={saving} disabled={!editName || !editUsername || saving}>
        Save changes
      </Button>
    {:else if panel === 'password'}
      {#if resetLink}
        <Button onclick={overview}>Done</Button>
        <Button variant="primary" onclick={copyLink}>
          <Icon name="copy" /> Copy link
        </Button>
      {:else}
        <Button variant="secondary" onclick={overview}>Cancel</Button>
        <Button
          variant="primary"
          loading={changingPassword}
          disabled={!canChangePassword}
          type="submit" form="set-password"
        >
          Set password
        </Button>
      {/if}
    {:else if panel !== 'overview'}
      <Button onclick={overview}>Done</Button>
    {/if}
  {/snippet}
</Modal>

<style>
  .summary section {
    display: flex;
    flex-direction: column;
    gap: var(--sp-3);
    padding-block: var(--sp-5);
    border-bottom: 1px solid var(--border-1);
  }
  .summary section:first-child { padding-top: var(--sp-1); }
  .summary section:last-child { padding-bottom: 0; border-bottom: none; }
  .line {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--sp-3);
  }
  .identity { flex: 1; min-width: 0; }
  .avatar {
    display: grid;
    place-items: center;
    flex: none;
    width: 42px;
    height: 42px;
    border-radius: 50%;
    background: var(--accent-subtle);
    border: 1px solid var(--border-1);
    color: var(--focus-ring);
    font-weight: 600;
  }
  .profile {
    display: grid;
    grid-template-columns: auto minmax(0, 1fr);
    gap: var(--sp-2) var(--sp-4);
  }
  .profile dt { color: var(--fg-3); }
  .profile dd { text-align: right; }
  .badges { display: flex; flex-wrap: wrap; gap: var(--sp-1); }
  .badges :global(.badge) { max-width: 100%; height: auto; min-height: 20px; white-space: normal; }
  .actions { display: grid; gap: var(--sp-1); }
  .actions button {
    background: var(--bg-2);
    border: 1px solid var(--border-1);
    border-radius: var(--radius);
    display: flex;
    align-items: center;
    gap: var(--sp-2);
    color: var(--fg-2);
    padding-inline: var(--sp-3);
    height: 38px;
    cursor: pointer;
    font-size: 13px;
  }
  .actions button :global(.au-icon:last-child) { margin-left: auto; color: var(--fg-4); }
  .actions button:hover { background: var(--bg-3); }
  .line a { color: var(--focus-ring); text-decoration: none; }
  .line a:hover { text-decoration: underline; }
  .events { list-style: none; }
  .events li { padding-block: var(--sp-2); border-top: 1px solid var(--border-0); }
  .event-label { display: block; }
  .event-label::first-letter { text-transform: uppercase; }
  .events time { text-align: right; }
  @media (pointer: coarse) {
    .actions button, .role-row { min-height: 44px; }
  }

  .app-pw-list {
    list-style: none;
    padding: 0;
    margin: 0;
    display: flex;
    flex-direction: column;
    gap: var(--sp-2);
  }
  .app-pw-row {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: var(--sp-3);
    padding: var(--sp-2) var(--sp-3);
    border: 1px solid var(--border-0);
    border-radius: var(--radius);
    background: var(--bg-1);
  }
  .app-pw-info { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
  .admin-note { margin-top: var(--sp-3); }

  .reset-option {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: var(--sp-2);
    padding-bottom: var(--sp-4);
    border-bottom: 1px solid var(--border-1);
  }
  .direct-label { margin: var(--sp-4) 0 var(--sp-3); }
  .reset-url {
    width: 100%;
    padding: var(--sp-3);
    color: var(--fg-1);
    background: var(--bg-1);
    border: 1px solid var(--border-1);
    border-radius: var(--radius);
  }

  .roles-list { display: flex; flex-direction: column; gap: var(--sp-1); }
  .roles-list > p { margin-bottom: var(--sp-2); }
  .role-row[aria-disabled="true"] { cursor: progress; }

  .role-row {
    display: flex;
    align-items: center;
    gap: var(--sp-3);
    padding: var(--sp-2) var(--sp-3);
    border-radius: var(--radius);
    background: var(--bg-1);
    border: 1px solid var(--border-0);
    width: 100%;
    text-align: left;
    cursor: pointer;
    transition: background var(--duration-micro) var(--ease-out),
                border-color var(--duration-micro) var(--ease-out);
  }

  .role-row:hover { background: var(--bg-2); }

  .role-row.assigned {
    background: var(--accent-subtle);
    border-color: rgba(59,130,246,0.3);
  }

  .role-row.assigned:hover { background: color-mix(in srgb, var(--accent-subtle) 80%, var(--bg-3)); }

  .role-row :global(.role-check) {
    font-size: 16px;
    flex-shrink: 0;
    color: var(--fg-4);
  }

  .role-row.assigned :global(.role-check) { color: var(--focus-ring); }

  .role-info {
    flex: 1;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .role-row .role-info .au-small { color: var(--fg-1); }
</style>
