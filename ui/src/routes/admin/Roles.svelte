<script lang="ts">
  import Icon from '../../lib/components/Icon.svelte';
  import { onMount } from 'svelte';
  import { getRoles, createRole, deleteRole, type Role } from '../../lib/api';
  import PageHeader from '../../lib/components/PageHeader.svelte';
  import Button from '../../lib/components/Button.svelte';
  import CopyId from '../../lib/components/CopyId.svelte';
  import Input from '../../lib/components/Input.svelte';
  import Modal from '../../lib/components/Modal.svelte';
  import ResponsiveTable from '../../lib/components/ResponsiveTable.svelte';
  import { toasts } from '../../lib/toast.svelte';

  let roles = $state<Role[]>([]);
  let loading = $state(true);
  let showCreate = $state(false);
  let confirmDelete = $state<Role | null>(null);

  let newName = $state('');
  let newDescription = $state('');
  let creating = $state(false);
  let deleting = $state(false);

  const SYSTEM_ROLES = new Set(['admin', 'user']);

  onMount(async () => {
    try {
      roles = await getRoles();
    } catch {
      toasts.error('Failed to load roles.');
    } finally {
      loading = false;
    }
  });

  async function handleCreate() {
    if (creating) return;
    creating = true;
    try {
      const r = await createRole({ name: newName, description: newDescription || undefined });
      roles = [...roles, r];
      showCreate = false;
      newName = newDescription = '';
      toasts.success('Role created.');
    } catch (err: any) {
      toasts.error(`Failed to create role: ${err.message}`);
    } finally {
      creating = false;
    }
  }

  async function handleDelete(role: Role) {
    if (deleting) return;
    deleting = true;
    try {
      await deleteRole(role.id);
      roles = roles.filter(r => r.id !== role.id);
      confirmDelete = null;
      toasts.success('Role deleted.');
    } catch (err: any) {
      toasts.error(`Failed to delete role: ${err.message}`);
    } finally {
      deleting = false;
    }
  }
</script>

<div class="au-page">
  <PageHeader title="Roles" description="{roles.length} total">
    <Button variant="primary" onclick={() => showCreate = true}>
      <Icon name="plus" /> Add role
    </Button>
  </PageHeader>

  {#if loading}
    <div class="au-loading au-fg-4 au-small">
      <Icon name="circle-notch" /> Loading…
    </div>
  {:else}
    <ResponsiveTable
      label="Roles"
      items={roles}
      getKey={(r) => r.id}
      hasActions={(r) => !SYSTEM_ROLES.has(r.name)}
      columns={[
        { key: 'name',        label: 'Name',        tdClass: 'au-fg-1 font-medium' },
        { key: 'description', label: 'Description', tdClass: 'au-fg-3 au-small' },
        { key: 'id',          label: 'ID' },
      ]}
    >
      {#snippet cell({ item, column })}
        {#if column.key === 'name'}{item.name}
        {:else if column.key === 'description'}{item.description ?? '—'}
        {:else if column.key === 'id'}<CopyId id={item.id} />
        {/if}
      {/snippet}
      {#snippet actions({ item })}
        <Button size="sm" variant="ghost" onclick={() => confirmDelete = item}>Delete</Button>
      {/snippet}
      {#snippet empty()}No roles yet.{/snippet}
    </ResponsiveTable>
  {/if}
</div>

{#if showCreate}
  <Modal drawer title="Add role" onclose={() => showCreate = false}>
    <form class="au-form" id="create-role" onsubmit={e => { e.preventDefault(); handleCreate(); }}>
      <Input label="Name" bind:value={newName} placeholder="viewer" />
      <Input label="Description" bind:value={newDescription} placeholder="Optional description" />
    </form>
    {#snippet actions()}
      <Button variant="secondary" onclick={() => showCreate = false}>Cancel</Button>
      <Button variant="primary" loading={creating} disabled={!newName || creating} type="submit" form="create-role">
        Create role
      </Button>
    {/snippet}
  </Modal>
{/if}

{#if confirmDelete}
  <Modal title="Delete role" onclose={() => confirmDelete = null}>
    <p class="au-small au-fg-2">
      Delete role <span class="au-mono">{confirmDelete.name}</span>?
      This removes the role from all users who have it.
    </p>
    {#snippet actions()}
      <Button variant="secondary" onclick={() => confirmDelete = null}>Cancel</Button>
      <Button variant="danger" loading={deleting} onclick={() => handleDelete(confirmDelete!)}>
        Delete role
      </Button>
    {/snippet}
  </Modal>
{/if}
