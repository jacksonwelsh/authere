<script lang="ts">
  import { untrack } from 'svelte';
  import { createApplication, updateApplication, type Application, type AppType, type CreateApplicationResponse, type Role } from '../../lib/api';
  import Button from '../../lib/components/Button.svelte';
  import Icon from '../../lib/components/Icon.svelte';
  import SshConfig from '../../lib/components/SshConfig.svelte';
  import WebConfig from './WebConfig.svelte';
  import Input from '../../lib/components/Input.svelte';
  import Modal from '../../lib/components/Modal.svelte';
  import RolePicker from '../../lib/components/RolePicker.svelte';

  let { app, setup, roles, onclose, onsaved, ondelete }: {
    app?: Application;
    setup?: { clientSecret?: string; sshToken?: string };
    roles: Role[];
    onclose: () => void;
    ondelete: () => void;
    onsaved: (saved: CreateApplicationResponse) => void;
  } = $props();

  // Each drawer owns a draft. Cancelling must leave the table and access policy untouched.
  const initial = untrack(() => app);
  let name = $state(initial?.name ?? '');
  let customSlug = $state(initial?.slug);
  const slug = $derived(customSlug ?? name.toLowerCase().replace(/[^a-z0-9_-]+/g, '-').slice(0, 64).replace(/^-+|-+$/g, ''));
  let type = $state<AppType>(initial?.app_type ?? 'forward_auth');
  let host = $state(initial?.host_pattern ?? '');
  let path = $state(initial?.path_prefix ?? '');
  let enabled = $state(initial?.enabled ?? true);
  let confidential = $state(initial?.oidc_confidential ?? true);
  let es256 = $state(initial?.oidc_es256 ?? false);
  let redirects = $state(initial?.oidc_redirect_uris.join('\n') ?? '');
  let logoutRedirects = $state(initial?.oidc_post_logout_redirect_uris.join('\n') ?? '');
  let selected = $state([...(initial?.required_roles ?? [])]);
  let access = $state(initial?.required_roles.length ? 'restricted' : 'all');
  let saving = $state(false);
  let showConfig = $state(untrack(() => !!setup));
  let sshBusy = $state(false);
  let webConfig = $state<ReturnType<typeof WebConfig>>();
  const busy = $derived(saving || sshBusy);
  const title = $derived.by(() => {
    if (!app) return 'Add application';
    if (!showConfig) return 'Edit application';
    if (type === 'ssh') return `SSH server · ${app.name}`;
    return type === 'oidc' ? 'OIDC client configuration' : 'Caddy forward auth config';
  });

  function back() {
    if (!busy) showConfig = false;
  }

  let error = $state('');
  let errorMessage = $state<HTMLParagraphElement>();

  $effect(() => {
    if (error) errorMessage?.scrollIntoView({ block: 'nearest' });
  });

  const needsRole = $derived(access === 'restricted' && !selected.length);
  const canSave = $derived(!saving && !!name.trim() && !!slug.trim() && !needsRole &&
    (type !== 'forward_auth' || !!host.trim()) && (type !== 'oidc' || !!redirects.trim()));

  function lines(value: string) {
    return value.split('\n').map(line => line.trim()).filter(Boolean);
  }

  async function save(event: SubmitEvent) {
    event.preventDefault();
    if (!canSave) return;
    const data: Partial<Application> = {
      name: name.trim(),
      required_roles: access === 'restricted' ? selected : [],
    };
    if (!app) {
      data.slug = slug.trim();
      data.app_type = type;
    }
    if (type === 'forward_auth') {
      data.host_pattern = host;
      // The update API ignores null. An empty prefix explicitly matches every path.
      if (path || app?.path_prefix) data.path_prefix = path;
    } else if (type === 'oidc') {
      data.oidc_redirect_uris = lines(redirects);
      data.oidc_post_logout_redirect_uris = lines(logoutRedirects);
      if (!app) data.oidc_confidential = confidential;
      if (es256 !== (app?.oidc_es256 ?? false)) data.oidc_es256 = es256;
    } else {
      data.enabled = enabled;
    }

    saving = true;
    error = '';
    try {
      onsaved(app ? await updateApplication(app.id, data) : await createApplication(data));
    } catch (err) {
      error = err instanceof Error ? err.message : 'Could not save this application.';
    } finally {
      saving = false;
    }
  }
</script>

<Modal drawer {title} width={640}
  onclose={() => { if (!busy) onclose(); }} onback={showConfig && !setup ? back : undefined}>
  {#snippet headerAction()}
    {#if app && !showConfig}
      <Button size="sm" disabled={saving} onclick={() => showConfig = true}>Config <Icon name="caret-right" /></Button>
    {/if}
  {/snippet}
  {#if showConfig && app}
    {#if type === 'ssh'}
      <SshConfig {app} initialToken={setup?.sshToken} bind:busy={sshBusy} />
    {:else}
      <WebConfig {app} clientSecret={setup?.clientSecret} bind:this={webConfig} />
    {/if}
  {:else}
    <form id="application-form" onsubmit={save}>
      <fieldset class="au-form" disabled={saving}>
        {#if app}
          <div class="identity au-small au-fg-3">
            <span>{type === 'ssh' ? 'SSH server' : type === 'forward_auth' ? 'Forward auth' : confidential ? 'Confidential OIDC client' : 'Public OIDC client'}</span>
            <span>Slug <span class="au-code-sm">{app.slug}</span></span>
          </div>
          <Input label="Name" bind:value={name} />
        {:else}
          <div class="pair">
            <Input label="Name" bind:value={name} placeholder="Photo library" />
            <Input label="Slug" value={slug} oninput={value => customSlug = value} placeholder="photo-library" />
          </div>
          <div class="field">
            <label class="au-nano au-fg-3" for="app-type">Type</label>
            <select id="app-type" class="au-input" bind:value={type}>
              <option value="forward_auth">Forward auth (Caddy)</option>
              <option value="oidc">OpenID Connect (OIDC)</option>
              <option value="ssh">SSH server</option>
            </select>
          </div>
        {/if}

        {#if type === 'forward_auth'}
          <Input label="Hostname or regex" bind:value={host} placeholder="photos.example.com" />
          <Input label="Path prefix (optional)" bind:value={path} placeholder="/protected" />
        {:else if type === 'oidc'}
          {#if !app}
            <div class="field">
              <label class="au-nano au-fg-3" for="client">Client authentication</label>
              <select id="client" class="au-input" bind:value={confidential}>
                <option value={true}>Confidential (client secret)</option>
                <option value={false}>Public (PKCE only)</option>
              </select>
            </div>
          {/if}
          <div class="field">
            <label class="au-nano au-fg-3" for="id-token-signing">ID token signing algorithm</label>
            <select id="id-token-signing" class="au-input" bind:value={es256}>
              <option value={false}>EdDSA (Ed25519, default)</option>
              <option value={true}>ES256 (P-256)</option>
            </select>
          </div>
          <div class="field">
            <label class="au-nano au-fg-3" for="redirect-uris">Redirect URIs (one per line)</label>
            <textarea id="redirect-uris" class="au-input" bind:value={redirects} rows="2"
              spellcheck="false" placeholder="https://photos.example.com/callback"></textarea>
          </div>
          <div class="field">
            <label class="au-nano au-fg-3" for="post-logout-uris">Post-logout redirect URIs (optional)</label>
            <textarea id="post-logout-uris" class="au-input" bind:value={logoutRedirects} rows="2"
              spellcheck="false" placeholder="https://photos.example.com/logged-out"></textarea>
          </div>
        {:else}
          <div class="field">
            <label class="au-nano au-fg-3" for="auth">SSH authorization</label>
            <select id="auth" class="au-input" bind:value={enabled}>
              <option value={true}>Enabled</option>
              <option value={false}>Disabled</option>
            </select>
          </div>
        {/if}
      </fieldset>

      <fieldset class="au-form access" disabled={saving}>
        <label class="au-h4" for="access">Who can sign in</label>
        <select id="access" class="au-input" bind:value={access}>
          <option value="all">{type === 'ssh' ? 'Any mapped user' : 'Any signed-in user'}</option>
          <option value="restricted">Require a role</option>
        </select>
        {#if type === 'ssh'}
          <p class="au-small au-fg-3">SSH users need an account mapping. Manage mappings in Config.</p>
        {/if}
        {#if access === 'restricted'}
          <p class="au-small au-fg-3">{needsRole ? 'Add at least one role to save.' : 'Users need any one of these roles.'}</p>
          <RolePicker {roles} bind:selected disabled={saving} />
        {/if}
      </fieldset>
      {#if error}<p bind:this={errorMessage} class="au-small au-danger" role="alert">{error}</p>{/if}
    </form>
  {/if}
  {#snippet actions()}
    {#if showConfig}
      <Button disabled={busy} onclick={onclose}>Close</Button>
      {#if type !== 'ssh'}
        <Button variant="primary" onclick={() => webConfig?.copyConfig()}>
          <Icon name="copy" /> Copy config
        </Button>
      {/if}
    {:else}
      {#if app}
        <button type="button" class="delete" disabled={saving} onclick={ondelete}>Delete</button>
      {/if}
      <Button disabled={saving} onclick={onclose}>Cancel</Button>
      <Button variant="primary" type="submit" form="application-form" loading={saving} disabled={!canSave}>
        {app ? 'Save changes' : 'Create application'}
      </Button>
    {/if}
  {/snippet}
</Modal>

<style>
  form { display: flex; flex-direction: column; gap: var(--sp-5); }
  fieldset { border: 0; min-width: 0; }
  .identity { display: flex; flex-wrap: wrap; justify-content: space-between; gap: var(--sp-2); }
  .pair { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: var(--sp-3); }
  .field { display: flex; flex-direction: column; gap: var(--sp-1); }
  .access { border-top: 1px solid var(--border-1); padding-top: var(--sp-4); }
  .delete {
    border: 0;
    background: none;
    color: var(--fg-3);
    font-size: 13px;
    margin-right: auto;
    cursor: pointer;
  }
  .delete:hover, .delete:focus-visible { color: var(--danger); }
  @media (max-width: 400px) {
    .pair { grid-template-columns: 1fr; }
  }
</style>
