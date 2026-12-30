<script lang="ts">
  import Icon from '../../lib/components/Icon.svelte';
  import { onMount } from 'svelte';
  import {
    getApplications, getRoles, deleteApplication,
    type Application, type CreateApplicationResponse, type Role
  } from '../../lib/api';
  import SshConfig from '../../lib/components/SshConfig.svelte';
  import PageHeader from '../../lib/components/PageHeader.svelte';
  import Button from '../../lib/components/Button.svelte';
  import CopyId from '../../lib/components/CopyId.svelte';
  import Badge from '../../lib/components/Badge.svelte';
  import ApplicationEditor from './ApplicationEditor.svelte';
  import Modal from '../../lib/components/Modal.svelte';
  import ResponsiveTable from '../../lib/components/ResponsiveTable.svelte';
  import { toasts } from '../../lib/toast.svelte';

  let apps = $state<Application[]>([]);
  let roles = $state<Role[]>([]);
  let loading = $state(true);
  let failed = $state(false);
  let editor = $state<{ app?: Application } | null>(null);
  let confirmDelete = $state(false);
  let sshConfig = $state<{ app: Application; token?: string } | null>(null);
  let configApp = $state<Application | null>(null);
  let deleting = $state(false);
  // Plaintext secret from the most recent create. Cleared when the modal closes.
  let freshClientSecret = $state<string | null>(null);

  function guessHostname(pattern: string | null): string | null {
    if (!pattern) return null;
    let s = pattern.trim();
    if (s.startsWith('^')) s = s.slice(1);
    if (s.endsWith('$')) s = s.slice(0, -1);
    s = s.replace(/\\\./g, '.');
    if (/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/i.test(s) && s.includes('.')) return s;
    return null;
  }

  function buildCaddySnippet(app: Application): string {
    // The browser knows the public issuer, not the internal auth listener.
    // An explicit placeholder avoids an extra proxy hop rewriting auth metadata.
    const upstreamHost = 'AUTHERE_INTERNAL_HOST:3000';
    const host = guessHostname(app.host_pattern) ?? 'your-app.example.com';
    const patternComment = `# host_pattern: ${app.host_pattern}`;
    const pathComment = app.path_prefix ? `\n    # path_prefix: ${app.path_prefix}` : '';

    return `# Use a direct Authere upstream; extra proxy hops must preserve X-Forwarded-Host.
${patternComment}${pathComment}
${host} {
    route {
        reverse_proxy /.authere/* ${upstreamHost} {
            header_up X-Authere-Target-Host {http.request.host}
        }

        forward_auth ${upstreamHost} {
            uri /api/auth/verify
            copy_headers X-Auth-User X-Auth-Username X-Auth-Roles X-Auth-Email
        }
        reverse_proxy YOUR_UPSTREAM:8080
    }
}`;
  }

  function buildOidcConfigText(app: Application): string {
    const origin = window.location.origin;
    const lines = [
      `# OIDC configuration for ${app.name}`,
      `issuer = ${origin}`,
      `discovery_url = ${origin}/.well-known/openid-configuration`,
      `jwks_uri = ${origin}/.well-known/jwks.json`,
      `authorization_endpoint = ${origin}/oauth/authorize`,
      `token_endpoint = ${origin}/oauth/token`,
      `userinfo_endpoint = ${origin}/oauth/userinfo`,
      `end_session_endpoint = ${origin}/oauth/end_session`,
      `client_id = ${app.oidc_client_id ?? ''}`,
    ];
    if (app.oidc_redirect_uris.length) {
      lines.push(`redirect_uris = ${app.oidc_redirect_uris.join(', ')}`);
    }
    lines.push('scopes = openid profile email roles');
    return lines.join('\n');
  }

  async function copyConfig() {
    if (!configApp) return;
    const text = configApp.app_type === 'oidc'
      ? buildOidcConfigText(configApp)
      : buildCaddySnippet(configApp);
    try {
      await navigator.clipboard.writeText(text);
      toasts.success('Copied.');
    } catch {
      toasts.error('Could not copy to clipboard.');
    }
  }

  async function copyClientSecret() {
    if (!freshClientSecret) return;
    try {
      await navigator.clipboard.writeText(freshClientSecret);
      toasts.success('Client secret copied.');
    } catch {
      toasts.error('Could not copy to clipboard.');
    }
  }

  onMount(() => { void loadApplications(); });

  async function loadApplications() {
    loading = true;
    failed = false;
    try {
      [apps, roles] = await Promise.all([getApplications(), getRoles()]);
    } catch {
      failed = true;
    } finally {
      loading = false;
    }
  }

  function saved({ oidc_client_secret, ssh_token, ...app }: CreateApplicationResponse) {
    const editing = !!editor?.app;
    editor = null;
    if (editing) {
      apps = apps.map(a => a.id === app.id ? app : a);
      toasts.success('Application updated.');
      return;
    }
    apps = [...apps, app];
    toasts.success('Application created.');
    if (app.app_type === 'ssh') {
      sshConfig = { app, token: ssh_token };
    } else if (app.app_type === 'oidc') {
      freshClientSecret = oidc_client_secret ?? null;
      configApp = app;
    }
  }

  async function handleDelete() {
    const app = editor?.app;
    if (!app || deleting) return;
    deleting = true;
    try {
      await deleteApplication(app.id);
      apps = apps.filter(a => a.id !== app.id);
      confirmDelete = false;
      editor = null;
      toasts.success('Application deleted.');
    } catch (err: any) {
      toasts.error(`Failed to delete: ${err.message}`);
    } finally {
      deleting = false;
    }
  }

  function closeConfig() {
    configApp = null;
    freshClientSecret = null;
  }

  const roleMap = $derived(new Map(roles.map(r => [r.id, r.name])));
  const selected = $derived(editor?.app ?? sshConfig?.app ?? configApp);
</script>

<div class="au-page">
  <PageHeader title="Applications" description={failed || loading ? undefined : `${apps.length} registered`}>
    <Button variant="primary" disabled={loading || failed} onclick={() => editor = {}}>
      <Icon name="plus" /> Add application
    </Button>
  </PageHeader>

  {#if loading}
    <div class="au-loading au-fg-4 au-small">
      <Icon name="circle-notch" /> Loading…
    </div>
  {:else if failed}
    <p role="alert">Could not load applications and roles. <Button onclick={loadApplications}>Try again</Button></p>
  {:else}
    <ResponsiveTable
      label="Applications"
      rowButton=".row-name"
      items={apps}
      getKey={(a) => a.id}
      columns={[
        { key: 'name',    label: 'Name',    tdClass: 'au-fg-1 font-medium' },
        { key: 'type',    label: 'Type' },
        { key: 'slug',    label: 'Slug',    tdClass: 'au-mono au-code-sm au-fg-3' },
        { key: 'target',  label: 'Target' },
        { key: 'roles',   label: 'Access' },
      ]}
    >
      {#snippet cell({ item, column })}
        {#if column.key === 'name'}
          <button class="row-name" class:current={selected?.id === item.id} aria-haspopup="dialog"
            title="Edit application" onclick={() => editor = { app: item }}>{item.name}</button>
        {:else if column.key === 'type'}
          {item.app_type === 'ssh' ? 'SSH' : item.app_type === 'oidc' ? 'OIDC' : 'Forward auth'}
        {:else if column.key === 'slug'}{item.slug}
        {:else if column.key === 'target'}
          {#if item.app_type === 'ssh'}
            <Badge variant={item.enabled ? 'success' : 'default'}>{item.enabled ? 'Enabled' : 'Disabled'}</Badge>
          {:else if item.app_type === 'oidc'}
            {#if item.oidc_client_id}<CopyId id={item.oidc_client_id} />{/if}
          {:else}
            <span class="au-code-sm au-fg-3">{item.host_pattern ?? ''}{item.path_prefix ?? ''}</span>
          {/if}
        {:else if column.key === 'roles'}
          {#if item.required_roles.length}
            {item.required_roles.map(id => roleMap.get(id) ?? id).join(', ')}
          {:else}
            <span class="au-fg-3">{item.app_type === 'ssh' ? 'Any mapped user' : 'Any signed-in user'}</span>
          {/if}
        {/if}
      {/snippet}
      {#snippet actions({ item })}
        <Button size="sm" variant="ghost" onclick={() => editor = { app: item }}>Edit</Button>
        {#if item.app_type === 'ssh'}
          <Button size="sm" variant="ghost" onclick={() => sshConfig = { app: item }}>Config</Button>
        {:else}
          <Button size="sm" variant="ghost" onclick={() => configApp = item}>Config</Button>
        {/if}
      {/snippet}
      {#snippet empty()}No applications yet.{/snippet}
    </ResponsiveTable>
  {/if}
</div>

{#if editor}
  <div inert={confirmDelete}>
    <ApplicationEditor app={editor.app} {roles} onclose={() => editor = null}
      onsaved={saved} ondelete={() => confirmDelete = true} />
  </div>
{/if}

{#if sshConfig}
  <SshConfig app={sshConfig.app} initialToken={sshConfig.token} onclose={() => sshConfig = null} />
{/if}

{#if configApp}
  <Modal drawer
    title={configApp.app_type === 'oidc' ? 'OIDC client configuration' : 'Caddy forward auth config'}
    width={640}
    onclose={closeConfig}
  >
    <div class="config-body">
      {#if configApp.app_type === 'oidc'}
        {#if freshClientSecret}
          <div class="secret-box">
            <p class="au-small au-fg-1">
              <Icon name="warning" />
              Copy the client secret now — it will not be shown again.
            </p>
            <pre class="snippet secret-snippet au-code-sm"><code>{freshClientSecret}</code></pre>
            <Button size="sm" variant="primary" onclick={copyClientSecret}>
              <Icon name="copy" /> Copy client secret
            </Button>
          </div>
        {/if}
        <p class="au-small au-fg-3">
          Use the discovery URL to configure {configApp.name}. The redirect URI must match a registered address exactly.
        </p>
        <pre class="snippet au-code-sm"><code>{buildOidcConfigText(configApp)}</code></pre>
        <p class="au-micro au-fg-4">
          Use the authorization code flow with PKCE (S256). Verify EdDSA signatures with the keys at
          <span class="au-mono">/.well-known/jwks.json</span>.
        </p>
      {:else}
        <p class="au-small au-fg-3">
          Add this to your Caddyfile for {configApp.name}. Check the hostname and replace
          <span class="au-mono">AUTHERE_INTERNAL_HOST:3000</span> and <span class="au-mono">YOUR_UPSTREAM:8080</span>
          with the addresses of Authere and your app.
        </p>
        <pre class="snippet au-code-sm"><code>{buildCaddySnippet(configApp)}</code></pre>
        <p class="au-micro au-fg-4">
          Unauthenticated requests are automatically redirected to authere's login page.
          After signing in, users are sent back to the original URL. Make sure
          <span class="au-mono">AUTHERE_ORIGIN</span> is set on the server.
        </p>
      {/if}
    </div>
    {#snippet actions()}
      <Button variant="secondary" onclick={closeConfig}>Close</Button>
      <Button variant="primary" onclick={copyConfig}>
        <Icon name="copy" /> Copy config
      </Button>
    {/snippet}
  </Modal>
{/if}

{#if confirmDelete && editor?.app}
  <Modal title="Delete application" onclose={() => { if (!deleting) confirmDelete = false; }}>
    <p class="au-small au-fg-2">
      Delete <span class="au-mono">{editor.app.slug}</span>?
      {#if editor.app.app_type === 'ssh'}
        This revokes the token and removes all account mappings for this SSH server.
      {:else if editor.app.app_type === 'oidc'}
        OIDC logins for this client will stop working immediately.
      {:else}
        Forward auth for this application will stop working immediately.
      {/if}
    </p>
    {#snippet actions()}
      <Button disabled={deleting} onclick={() => confirmDelete = false}>Cancel</Button>
      <Button variant="danger" loading={deleting} onclick={handleDelete}>
        Delete application
      </Button>
    {/snippet}
  </Modal>
{/if}

<style>
  .config-body { display: flex; flex-direction: column; gap: var(--sp-3); }
  .snippet {
    background: var(--bg-1);
    border: 1px solid var(--border-0);
    border-radius: var(--radius);
    padding: var(--sp-3);
    margin: 0;
    overflow-x: auto;
    color: var(--fg-2);
    white-space: pre;
  }
  .secret-box {
    display: flex;
    flex-direction: column;
    gap: var(--sp-2);
    padding: var(--sp-3);
    border: 1px solid var(--accent);
    background: var(--accent-subtle);
    border-radius: var(--radius);
  }
  .secret-snippet { font-weight: 500; }
</style>
