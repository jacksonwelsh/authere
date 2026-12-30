<script lang="ts">
  import Icon from '../../lib/components/Icon.svelte';
  import { onMount } from 'svelte';
  import {
    getApplications, getRoles, deleteApplication,
    type Application, type CreateApplicationResponse, type Role
  } from '../../lib/api';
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
  let editor = $state<{
    app?: Application;
    setup?: { clientSecret?: string; sshToken?: string };
  } | null>(null);
  let confirmDelete = $state(false);
  let deleting = $state(false);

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
    if (editor?.app) {
      apps = apps.map(a => a.id === app.id ? app : a);
      editor = null;
      toasts.success('Application updated.');
      return;
    }
    apps = [...apps, app];
    toasts.success('Application created.');
    // One-time credentials only live in the initial setup view, never in the table.
    editor = app.app_type === 'forward_auth' ? null : {
      app, setup: { clientSecret: oidc_client_secret, sshToken: ssh_token },
    };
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

  const roleMap = $derived(new Map(roles.map(r => [r.id, r.name])));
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
          <button class="row-name" class:current={editor?.app?.id === item.id} aria-haspopup="dialog"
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
          <span class="row-end">
            {#if item.required_roles.length}
              {item.required_roles.map(id => roleMap.get(id) ?? id).join(', ')}
            {:else}
              <span class="au-fg-3">{item.app_type === 'ssh' ? 'Any mapped user' : 'Any signed-in user'}</span>
            {/if}
          </span>
        {/if}
      {/snippet}
      {#snippet empty()}No applications yet.{/snippet}
    </ResponsiveTable>
  {/if}
</div>

{#if editor}
  <div inert={confirmDelete}>
    {#key editor.app?.id}
      <ApplicationEditor app={editor.app} setup={editor.setup} {roles} onclose={() => editor = null}
        onsaved={saved} ondelete={() => confirmDelete = true} />
    {/key}
  </div>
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
