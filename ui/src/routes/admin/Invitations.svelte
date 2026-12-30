<script lang="ts">
  import Icon from '../../lib/components/Icon.svelte';
  import { onMount } from 'svelte';
  import { getInvitations, createInvitation, deleteInvitation, type Invitation } from '../../lib/api';
  import Badge from '../../lib/components/Badge.svelte';
  import PageHeader from '../../lib/components/PageHeader.svelte';
  import Button from '../../lib/components/Button.svelte';
  import Input from '../../lib/components/Input.svelte';
  import Modal from '../../lib/components/Modal.svelte';
  import ResponsiveTable from '../../lib/components/ResponsiveTable.svelte';
  import { toasts } from '../../lib/toast.svelte';

  let invitations = $state<Invitation[]>([]);
  let loading = $state(true);
  let showCreate = $state(false);
  let confirmDelete = $state<Invitation | null>(null);
  let creating = $state(false);
  let deleting = $state(false);

  // Create form
  let newLabel = $state('');
  let newMaxUses = $state('');
  let newExpiresAt = $state('');

  onMount(async () => {
    try {
      invitations = await getInvitations();
    } catch {
      toasts.error('Failed to load invitations.');
    } finally {
      loading = false;
    }
  });

  function inviteUrl(id: string) {
    return `${window.location.origin}/register?invite=${id}`;
  }

  async function copyInviteLink(inv: Invitation) {
    try {
      await navigator.clipboard.writeText(inviteUrl(inv.id));
      toasts.success('Invite link copied.');
    } catch {
      toasts.error('Could not copy to clipboard.');
    }
  }

  function resetCreateForm() {
    newLabel = '';
    newMaxUses = '';
    newExpiresAt = '';
  }

  async function handleCreate() {
    if (creating) return;
    creating = true;
    try {
      const data: { label?: string; max_uses?: number; expires_at?: number } = {};
      if (newLabel.trim()) data.label = newLabel.trim();
      if (newMaxUses) data.max_uses = Number(newMaxUses);
      if (newExpiresAt) data.expires_at = Math.floor(new Date(newExpiresAt).getTime() / 1000);

      const inv = await createInvitation(data);
      // Creation accepts only future expiry dates and positive use limits.
      // The list endpoint adds the status and the creator's username.
      invitations = [{ ...inv, created_by_username: null, status: 'active' }, ...invitations];
      showCreate = false;
      resetCreateForm();
      toasts.success('Invitation created.');
    } catch (err: any) {
      toasts.error(`Failed to create invitation: ${err.message}`);
    } finally {
      creating = false;
    }
  }

  async function handleDelete() {
    if (!confirmDelete || deleting) return;
    deleting = true;
    try {
      await deleteInvitation(confirmDelete.id);
      invitations = invitations.filter(i => i.id !== confirmDelete!.id);
      confirmDelete = null;
      toasts.success('Invitation deleted.');
    } catch (err: any) {
      toasts.error(`Failed to delete: ${err.message}`);
    } finally {
      deleting = false;
    }
  }

  function formatDate(ts: number | null) {
    if (!ts) return '—';
    return new Date(ts * 1000).toLocaleDateString(undefined, {
      year: 'numeric', month: 'short', day: 'numeric',
    });
  }

  function statusVariant(status: string): 'success' | 'warning' | 'default' {
    if (status === 'active') return 'success';
    if (status === 'exhausted') return 'warning';
    return 'default';
  }
</script>

<div class="au-page">
  <PageHeader title="Invitations" description="{invitations.length} total">
    <Button variant="primary" onclick={() => showCreate = true}>
      <Icon name="plus" /> New invitation
    </Button>
  </PageHeader>

  {#if loading}
    <div class="au-loading au-fg-4 au-small">
      <Icon name="circle-notch" /> Loading…
    </div>
  {:else}
    <ResponsiveTable
      label="Invitations"
      items={invitations}
      getKey={(i) => i.id}
      columns={[
        { key: 'code',    label: 'Code' },
        { key: 'label',   label: 'Label',   tdClass: 'au-fg-2' },
        { key: 'uses',    label: 'Uses',    tdClass: 'au-fg-3' },
        { key: 'expires', label: 'Expires', tdClass: 'au-fg-3' },
        { key: 'created', label: 'Created', tdClass: 'au-fg-3' },
        { key: 'status',  label: 'Status' },
      ]}
    >
      {#snippet cell({ item, column })}
        {#if column.key === 'code'}
          <span class="code-cell">
            <span class="au-mono au-code-sm au-fg-4">{item.id.slice(0, 12)}…</span>
            <button
              class="icon-btn"
              onclick={() => copyInviteLink(item)}
              title="Copy invite link"
              aria-label={`Copy invite link for ${item.label ?? item.id}`}
            >
              <Icon name="link" />
            </button>
          </span>
        {:else if column.key === 'label'}{item.label || '—'}
        {:else if column.key === 'uses'}{item.uses}{item.max_uses != null ? ` / ${item.max_uses}` : ''}
        {:else if column.key === 'expires'}{formatDate(item.expires_at)}
        {:else if column.key === 'created'}{formatDate(item.created_at)}
        {:else if column.key === 'status'}<Badge variant={statusVariant(item.status)}>{item.status}</Badge>
        {/if}
      {/snippet}
      {#snippet actions({ item })}
        <Button size="sm" variant="ghost" onclick={() => confirmDelete = item}>Delete</Button>
      {/snippet}
      {#snippet empty()}No invitations yet.{/snippet}
    </ResponsiveTable>
  {/if}
</div>

{#if showCreate}
  <Modal drawer title="New invitation" onclose={() => { showCreate = false; resetCreateForm(); }}>
    <form class="au-form" id="create-invite" onsubmit={e => { e.preventDefault(); handleCreate(); }}>
      <Input label="Label" bind:value={newLabel} placeholder="Optional description" />
      <Input
        label="Max uses"
        type="number"
        bind:value={newMaxUses}
        placeholder="Unlimited"
      />
      <Input label="Expires at" type="datetime-local" bind:value={newExpiresAt} />
    </form>
    {#snippet actions()}
      <Button variant="secondary" onclick={() => { showCreate = false; resetCreateForm(); }}>Cancel</Button>
      <Button variant="primary" loading={creating} type="submit" form="create-invite">Create</Button>
    {/snippet}
  </Modal>
{/if}

{#if confirmDelete}
  <Modal title="Delete invitation" onclose={() => confirmDelete = null}>
    <p class="au-small">
      Delete this invitation?
      {#if confirmDelete.label}<strong>{confirmDelete.label}</strong>{/if}
      Users who already registered with it are unaffected.
    </p>
    {#snippet actions()}
      <Button variant="secondary" onclick={() => confirmDelete = null}>Cancel</Button>
      <Button variant="danger" onclick={handleDelete} loading={deleting}>Delete</Button>
    {/snippet}
  </Modal>
{/if}

<style>
  .code-cell {
    display: inline-flex;
    align-items: center;
    gap: var(--sp-2);
    white-space: nowrap;
  }

  .icon-btn {
    background: none;
    border: none;
    cursor: pointer;
    color: var(--fg-4);
    padding: var(--sp-1);
    border-radius: var(--radius);
    font-size: 14px;
    display: inline-flex;
    align-items: center;
    transition: color var(--duration-micro) var(--ease-out),
                background var(--duration-micro) var(--ease-out);
  }
  .icon-btn:hover { background: var(--bg-3); color: var(--fg-2); }
</style>
