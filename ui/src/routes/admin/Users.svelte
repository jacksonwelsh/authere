<script lang="ts">
  import { onMount } from 'svelte';
  import { getUsers, createUser, type User } from '../../lib/api';
  import Icon from '../../lib/components/Icon.svelte';
  import PageHeader from '../../lib/components/PageHeader.svelte';
  import Button from '../../lib/components/Button.svelte';
  import CopyId from '../../lib/components/CopyId.svelte';
  import Input from '../../lib/components/Input.svelte';
  import Modal from '../../lib/components/Modal.svelte';
  import ResponsiveTable from '../../lib/components/ResponsiveTable.svelte';
  import { toasts } from '../../lib/toast.svelte';
  import UserDetails from './UserDetails.svelte';

  let { onupdated }: { onupdated?: (user: User) => void } = $props();
  let users = $state.raw<User[]>([]);
  let loading = $state(true);
  let failed = $state(false);
  let showCreate = $state(false);
  let selected = $state.raw<User | null>(null);
  let search: HTMLInputElement;
  let query = $state('');
  const term = $derived(query.trim().toLowerCase());
  const matches = $derived(term
    ? users.filter(user => [user.name, user.username, user.email].some(value => value?.toLowerCase().includes(term)))
    : users);
  const count = $derived(term ? `${matches.length} of ${users.length}` : `${users.length} total`);

  async function loadUsers() {
    loading = true;
    failed = false;
    try {
      users = await getUsers();
    } catch {
      failed = true;
    } finally {
      loading = false;
    }
  }

  onMount(() => { void loadUsers(); });

  function handleShortcut(event: KeyboardEvent) {
    if (event.defaultPrevented || event.isComposing || event.altKey || event.ctrlKey || event.metaKey ||
        showCreate || selected || search.closest('[inert]')) return;
    if (event.key === 'Escape' && event.target === search) {
      query = '';
      return;
    }
    if (event.key !== '/' || !(event.target instanceof HTMLElement) ||
        event.target.isContentEditable || event.target.closest('input, textarea, select, [role="dialog"]')) return;
    event.preventDefault();
    search.focus();
    search.select();
  }

  function userUpdated(updated: User) {
    users = users.map(user => user.id === updated.id ? updated : user);
    if (selected?.id === updated.id) selected = updated;
    onupdated?.(updated);
  }

  // Create form
  let newUsername = $state('');
  let newName = $state('');
  let newEmail = $state('');
  let newPassword = $state('');
  let creating = $state(false);

  async function handleCreate() {
    if (creating) return;
    creating = true;
    try {
      const u = await createUser({ username: newUsername, name: newName, email: newEmail, password: newPassword });
      users = [...users, u];
      query = '';
      showCreate = false;
      newUsername = newName = newEmail = newPassword = '';
      toasts.success('User created.');
    } catch (err: any) {
      toasts.error(`Failed to create user: ${err.message}`);
    } finally {
      creating = false;
    }
  }
</script>

<svelte:window onkeydown={handleShortcut} />

<div class="au-page">
  <PageHeader title="Users" description={failed ? 'Directory unavailable' : loading ? 'Loading directory…' : count}>
    <div class="search">
      <Icon name="magnifying-glass" />
      <input type="search" class="au-input" aria-label="Search users" aria-keyshortcuts="/"
        placeholder="Name, username or email" bind:this={search} bind:value={query} />
      {#if query}
        <button aria-label="Clear search" onclick={() => { query = ''; search.focus(); }}><Icon name="x" /></button>
      {:else}
        <kbd aria-hidden="true">/</kbd>
      {/if}
    </div>
    <Button variant="primary" onclick={() => showCreate = true}>
      <Icon name="plus" /> Add user
    </Button>
  </PageHeader>

  {#if loading}
    <div class="au-loading au-fg-4 au-small">
      <Icon name="circle-notch" /> Loading…
    </div>
  {:else if failed}
    <p role="alert">Could not load users. <Button onclick={loadUsers}>Try again</Button></p>
  {:else}
    <ResponsiveTable
      label="Users"
      rowButton=".user-name"
      items={matches}
      getKey={(u) => u.id}
      columns={[
        { key: 'name',     label: 'Name' },
        { key: 'username', label: 'Username', tdClass: 'au-fg-2 au-mono au-code-sm' },
        { key: 'email',    label: 'Email',    tdClass: 'au-fg-3 au-small' },
        { key: 'id',       label: 'ID' },
      ]}
    >
      {#snippet cell({ item, column })}
        {#if column.key === 'name'}
          <button class="user-name" class:current={selected?.id === item.id}
            aria-haspopup="dialog" onclick={() => selected = item}>{item.name}</button>
        {:else if column.key === 'username'}{item.username}
        {:else if column.key === 'email'}{item.email || '—'}
        {:else if column.key === 'id'}
          <span class="user-id"><CopyId id={item.id} /></span>
        {/if}
      {/snippet}
      {#snippet empty()}
        {#if term}No users match your search.{:else}No users yet. Add one to get started.{/if}
      {/snippet}
    </ResponsiveTable>
  {/if}
</div>

{#if selected}
  <UserDetails user={selected} onupdated={userUpdated} onclose={() => selected = null} />
{/if}

<!-- Create user modal -->
{#if showCreate}
  <Modal title="Add user" onclose={() => showCreate = false}>
    <form class="au-form" id="create-user" onsubmit={(e) => { e.preventDefault(); handleCreate(); }}>
      <Input label="Username" bind:value={newUsername} placeholder="jane" />
      <Input label="Full name" bind:value={newName} placeholder="Jane Smith" />
      <Input label="Email" type="email" bind:value={newEmail} placeholder="jane@example.com" />
      <Input label="Password" type="password" bind:value={newPassword} placeholder="Min. 12 characters" />
    </form>
    {#snippet actions()}
      <Button variant="secondary" onclick={() => showCreate = false}>Cancel</Button>
      <Button
        variant="primary"
        loading={creating}
        disabled={!newUsername || !newName || !newEmail || !newPassword || creating}
        type="submit"
        form="create-user"
      >
        Create user
      </Button>
    {/snippet}
  </Modal>
{/if}

<style>
  .search {
    position: relative;
    display: flex;
    align-items: center;
    width: min(300px, 100%);
    margin-left: auto;
    color: var(--fg-4);
  }
  .search :global(> .au-icon) { position: absolute; left: 10px; font-size: 16px; }
  .search input { padding-inline: var(--sp-8) var(--sp-10); }
  .search input::-webkit-search-cancel-button { display: none; }
  .search kbd {
    position: absolute;
    right: var(--sp-2);
    padding: 0 5px;
    border: 1px solid var(--border-2);
    border-radius: var(--radius);
    font-size: 11px;
    pointer-events: none;
  }
  .search button {
    position: absolute;
    right: 0;
    height: 100%;
    width: 36px;
    border: 0;
    color: var(--fg-3);
    background: none;
    cursor: pointer;
  }
  .user-name {
    font: inherit;
    font-weight: 500;
    color: var(--fg-1);
    cursor: pointer;
    background: none;
    border: none;
    text-align: left;
    overflow-wrap: anywhere;
  }
  :global(tr:hover) .user-name, .user-name:focus-visible, .user-name.current, .search button:hover {
    color: var(--focus-ring);
  }
  .au-page :global(tr:has(.user-name.current)) {
    background: var(--accent-subtle);
    box-shadow: inset 2px 0 var(--accent);
  }
  .user-id {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--sp-2);
    color: var(--fg-4);
  }
  .user-id::after {
    content: '';
    width: 6px;
    height: 6px;
    margin-right: 4px;
    border: solid currentColor;
    border-width: 1px 1px 0 0;
    transform: rotate(45deg);
  }
  @media (max-width: 639.98px) {
    .search { order: 1; width: 100%; }
    .search kbd { display: none; }
    .search input { padding-right: var(--sp-8); }
  }
</style>
