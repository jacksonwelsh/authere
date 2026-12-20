<script lang="ts">
  import { onMount } from 'svelte';
  import {
    getSshSettings, setSshPolicy, getUsers, addSshMapping, removeSshMapping, rotateSshToken, revokeSshToken,
    type AutoMapping, type Application, type SshMapping, type SshSettings, type User,
  } from '../api';
  import { toasts } from '../toast.svelte';
  import Button from './Button.svelte';
  import Input from './Input.svelte';
  import Modal from './Modal.svelte';

  let { app, initialToken, onclose }: {
    app: Application;
    initialToken?: string;
    onclose: () => void;
  } = $props();

  let settings = $state<SshSettings | null>(null);
  let users = $state<User[]>([]);
  let token = $state('');
  let mode = $state<AutoMapping>('off');
  let userId = $state('');
  let account = $state('');
  let error = $state('');
  let busy = $state(false);
  let confirm = $state<'rotate' | 'revoke' | SshMapping | null>(null);
  const duplicate = $derived(settings?.mappings.some(m => m.account === account.trim() && m.user_id === userId));
  const userNames = $derived(new Map(users.map(user => [user.id, user.username])));

  onMount(() => {
    token = initialToken ?? '';
    load();
  });

  async function load() {
    error = '';
    try {
      [settings, users] = await Promise.all([getSshSettings(app.id), getUsers()]);
      mode = settings.auto_mapping;
    } catch {
      error = 'Could not load SSH settings.';
    }
  }

  async function savePolicy() {
    if (busy || !settings || mode === settings.auto_mapping) return;
    busy = true;
    error = '';
    try {
      await setSshPolicy(app.id, mode);
      settings.auto_mapping = mode;
      toasts.success('Mapping policy saved.');
    } catch {
      error = 'Could not save mapping policy.';
    } finally { busy = false; }
  }

  async function add() {
    if (busy || !settings || !userId || !account.trim() || duplicate) return;
    busy = true;
    error = '';
    try {
      const mapping = await addSshMapping(app.id, userId, account.trim());
      settings.mappings.push(mapping);
      userId = account = '';
      toasts.success('Account mapped.');
    } catch (err) {
      error = err instanceof Error ? err.message : 'Could not add mapping.';
    } finally { busy = false; }
  }

  async function applyChange() {
    if (busy || !settings || !confirm) return;
    busy = true;
    error = '';
    try {
      if (confirm === 'rotate') {
        token = (await rotateSshToken(app.id)).ssh_token;
        settings.token_active = true;
      } else if (confirm === 'revoke') {
        await revokeSshToken(app.id);
        settings.token_active = false;
        token = '';
        toasts.success('Server token revoked.');
      } else {
        const id = confirm.id;
        await removeSshMapping(app.id, id);
        settings.mappings = settings.mappings.filter(m => m.id !== id);
        toasts.success('Mapping removed.');
      }
      confirm = null;
    } catch {
      error = 'Could not update SSH settings. Reopen Config to check the current state.';
    } finally { busy = false; }
  }

  async function copyToken() {
    try {
      await navigator.clipboard.writeText(token);
      toasts.success('Server token copied.');
    } catch { toasts.error('Could not copy the token.'); }
  }
</script>

<Modal title={`SSH server · ${app.name}`} width={580} onclose={() => { if (!busy) onclose(); }}>
  <div class="content">
    {#if confirm}
      <p class="au-small">
        {#if confirm === 'rotate'}
          {settings?.token_active ? 'Replace this token? The old token will stop working immediately.' : 'Generate a new token for this server?'}
        {:else if confirm === 'revoke'}
          Revoke the server token? New SSH authorizations will stop until you generate and install a new token.
        {:else}
          Remove access to <strong>{confirm.account}</strong> for <strong>{userNames.get(confirm.user_id) ?? confirm.user_id}</strong> on this server?
        {/if}
      </p>
    {:else}
      {#if !app.enabled}
        <p class="au-small warning">This SSH application is disabled. Enable it in Edit to allow connections.</p>
      {/if}
      {#if token}
        <div class="token">
          <strong class="au-small">Copy this server token now. It is only shown once.</strong>
          <code class="au-code-sm">{token}</code>
          <Button size="sm" onclick={copyToken}>Copy token</Button>
        </div>
      {/if}
      {#if settings}
        <section>
          <h3 class="au-h4">Server token</h3>
          <p class="au-small au-fg-3">The OpenSSH helper uses this token to check each key offer.</p>
          <code class="au-code-sm">POST {window.location.origin}/api/ssh/authorize</code>
          <details class="au-small">
            <summary>OpenSSH configuration</summary>
            <p>Install deploy/ssh_authorized_keys.py as a root-owned executable at /usr/local/bin/authere-ssh. Set the HTTPS origin and token in /etc/authere/ssh.json as described in the README.</p>
            <p>Add these lines to sshd_config after creating the dedicated authere-ssh service user.</p>
            <pre class="au-code-sm">AuthorizedKeysCommand /usr/local/bin/authere-ssh %u %t %k
AuthorizedKeysCommandUser authere-ssh</pre>
            <p>Keep a recovery session open and validate with <code>sshd -t</code> before reloading. Local authorized keys can still grant access independently.</p>
          </details>
          <div class="row">
            {#if settings.token_active}
              <Button size="sm" disabled={busy} onclick={() => confirm = 'rotate'}>Rotate token</Button>
              <Button size="sm" variant="ghost" disabled={busy} onclick={() => confirm = 'revoke'}>Revoke token</Button>
            {:else}
              <span class="au-small warning">No active token</span>
              <Button size="sm" disabled={busy} onclick={() => confirm = 'rotate'}>Generate token</Button>
            {/if}
          </div>
        </section>
        <section>
          <label class="au-h4" for="ssh-mode">Automatic mapping</label>
          <select id="ssh-mode" bind:value={mode} disabled={busy}>
            <option value="off">Off · manual mappings only</option>
            <option value="ssh">OpenSSH · host allowlist</option>
            <option value="sftp">SFTP · new virtual accounts</option>
          </select>
          {#if mode === 'ssh'}
            <p class="au-small au-fg-3">Pin each approved local login and UID in the helper’s auto_accounts setting. The helper checks the allowlist on every connection.</p>
          {:else if mode === 'sftp'}
            <p class="au-small au-fg-3">Use only with a virtual account service that checks for existing accounts and folders. Users with eligible names and keys can connect without manual approval.</p>
          {/if}
          <p class="au-small au-fg-3">Automatic mappings require an exact username match on first use. Previously used names and removed grants need manual approval. Switching mode stops grants from the previous mode.</p>
          {#if mode !== settings.auto_mapping}
            <div class="row">
              <Button size="sm" variant="primary" disabled={busy} onclick={savePolicy}>Save mapping policy</Button>
            </div>
          {/if}
        </section>
        <section>
          <h3 class="au-h4">Account mappings</h3>
          <p class="au-small au-fg-3">To restore access to a protected name, select the verified owner and add the exact local account below. Mappings follow the Authere user ID through renames.</p>
          {#each settings.mappings as mapping (mapping.id)}
            <div class="mapping">
              <span class="au-small" title={mapping.user_id}>{userNames.get(mapping.user_id) ?? mapping.user_id} → <code>{mapping.account}</code>
                {#if mapping.source !== 'manual'}
                  <small> · Automatic{mapping.source !== settings.auto_mapping ? ' (paused)' : ''}</small>
                {/if}
              </span>
              <Button size="sm" variant="ghost" disabled={busy} onclick={() => confirm = mapping}>Remove</Button>
            </div>
          {:else}
            <p class="au-small">No mappings yet. {settings.auto_mapping === 'off' ? 'All key offers are denied.' : 'Eligible accounts appear here after the first approved key offer.'}</p>
          {/each}
          <div class="inputs">
            <div>
              <label class="au-nano au-fg-3" for="ssh-user">Authere user</label>
              <select id="ssh-user" bind:value={userId} disabled={busy}>
                <option value="">Select a user</option>
                {#each users as user (user.id)}
                  <option value={user.id} disabled={user.active === false}>{user.username} · {user.name}{user.active === false ? ' (inactive)' : ''}</option>
                {/each}
              </select>
            </div>
            <Input label="Local account" bind:value={account} placeholder="deploy" disabled={busy} autocomplete="off" />
          </div>
          {#if duplicate}<p class="au-small">This user already has this mapping.</p>{/if}
          <div class="row">
            <Button variant="primary" disabled={busy || !userId || !account.trim() || duplicate} loading={busy} onclick={add}>Add mapping</Button>
          </div>
        </section>
      {:else if error}
        <Button onclick={load}>Try again</Button>
      {:else}
        <p class="au-small">Loading SSH settings…</p>
      {/if}
    {/if}
    {#if error}<p class="au-small au-danger" role="alert">{error}</p>{/if}
  </div>
  {#snippet actions()}
    {#if confirm}
      <Button disabled={busy} onclick={() => { confirm = null; error = ''; }}>Cancel</Button>
      <Button variant="danger" disabled={busy} loading={busy} onclick={applyChange}>
        {confirm === 'rotate' ? 'Confirm new token' : confirm === 'revoke' ? 'Confirm revocation' : 'Remove mapping'}
      </Button>
    {:else}
      <Button disabled={busy} onclick={onclose}>Close</Button>
    {/if}
  {/snippet}
</Modal>

<style>
  .content, section, .token { display: flex; flex-direction: column; gap: var(--sp-2); overflow-wrap: anywhere; }
  .content { gap: var(--sp-4); }
  section + section { border-top: 1px solid var(--border-1); padding-top: var(--sp-4); }
  .token { align-items: flex-start; background: var(--accent-subtle); padding: var(--sp-3); border-radius: var(--radius); }
  .token code { max-width: 100%; }
  summary { cursor: pointer; }
  details p, pre { margin: var(--sp-2) 0 0; }
  pre { white-space: pre-wrap; }
  .row, .mapping { display: flex; align-items: center; gap: var(--sp-2); flex-wrap: wrap; }
  .mapping { justify-content: space-between; padding-left: var(--sp-2); background: var(--bg-1); border-radius: var(--radius); }
  .inputs { display: grid; gap: var(--sp-2); grid-template-columns: repeat(2, minmax(0, 1fr)); }
  label { display: block; margin-bottom: var(--sp-1); }
  select {
    width: 100%;
    height: 32px;
    padding: 0 var(--sp-8) 0 var(--sp-3);
    appearance: none;
    background: var(--bg-2) url("data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 12 8' fill='none' stroke='%23b4bcd0' stroke-width='1.5' stroke-linecap='round' stroke-linejoin='round'><path d='M1 1.5l5 5 5-5'/></svg>") no-repeat right var(--sp-3) center / 12px 8px;
    border: 1px solid var(--border-1);
    border-radius: var(--radius);
    color: var(--fg-1);
    font-size: 13px;
    text-overflow: ellipsis;
  }
  @media (forced-colors: active) {
    select { appearance: auto; background-image: none; padding-inline: var(--sp-3); }
  }
  .warning { color: var(--warning); }
  @media (max-width: 639.98px) {
    .inputs { grid-template-columns: minmax(0, 1fr); }
    select { height: 40px; font-size: 16px; }
  }
</style>
