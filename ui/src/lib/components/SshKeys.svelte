<script lang="ts">
  import { onMount } from 'svelte';
  import { ApiError, addMySshKey, deleteMySshKey, listMySshKeys, type SshKey } from '../api';
  import { toasts } from '../toast.svelte';
  import Button from './Button.svelte';
  import Input from './Input.svelte';
  import Modal from './Modal.svelte';

  let keys = $state<SshKey[]>([]);
  let loading = $state(true);
  let failed = $state(false);
  let adding = $state(false);
  let removing = $state<SshKey | null>(null);
  let name = $state('');
  let publicKey = $state('');
  let busy = $state(false);
  let error = $state('');

  const inputError = $derived(
    /-----BEGIN .*PRIVATE KEY-----/.test(publicKey)
      ? 'This looks like a private key. Paste the contents of your .pub file instead.'
      : /[\r\n]/.test(publicKey.trim()) ? 'Paste one public key at a time.' : ''
  );
  const canAdd = $derived(!busy && !!name.trim() && !!publicKey.trim() && !inputError);

  async function load() {
    loading = true;
    failed = false;
    try { keys = await listMySshKeys(); }
    catch { failed = true; }
    finally { loading = false; }
  }
  onMount(load);

  function close() {
    if (busy) return;
    adding = false;
    removing = null;
    name = publicKey = error = '';
  }

  async function save() {
    if (busy || (!removing && !canAdd)) return;
    busy = true;
    error = '';
    try {
      if (removing) {
        const id = removing.id;
        await deleteMySshKey(id);
        keys = keys.filter(key => key.id !== id);
        toasts.success('SSH key removed.');
      } else {
        const key = await addMySshKey(name.trim(), publicKey.trim());
        keys = [key, ...keys];
        toasts.success('SSH key added.');
      }
    } catch (err) {
      error = err instanceof ApiError ? err.message : 'Could not save your changes. Try again.';
      return;
    } finally {
      busy = false;
    }
    close();
  }

  async function copy(key: SshKey) {
    try {
      await navigator.clipboard.writeText(key.public_key);
      toasts.success('Public key copied.');
    } catch {
      toasts.error('Could not copy the public key.');
    }
  }
</script>

<section aria-labelledby="ssh-heading">
  <div>
    <h2 class="au-h4" id="ssh-heading">SSH public keys</h2>
    <p class="au-small au-fg-3">Manage keys for SSH servers that use Authere. These keys can’t sign you in to Authere.</p>
  </div>
  {#if loading}
    <p class="au-small au-fg-3">Loading SSH keys…</p>
  {:else if failed}
    <p class="au-small" role="alert">Could not load your SSH keys.</p>
    <Button onclick={load}>Try again</Button>
  {:else}
    {#if keys.length}
      <ul>
        {#each keys as key (key.id)}
          <li>
            <strong class="au-small">{key.name}</strong>
            <span class="au-micro au-fg-3">{key.public_key.split(' ')[0]} · Added {new Date(key.created_at * 1000).toLocaleDateString()}</span>
            <code class="au-code-sm">{key.fingerprint}</code>
            <div class="actions">
              <Button variant="ghost" size="sm" onclick={() => copy(key)}>Copy key</Button>
              <Button variant="ghost" size="sm" onclick={() => removing = key}>Remove</Button>
            </div>
          </li>
        {/each}
      </ul>
    {:else}
      <p class="au-small au-fg-3">No SSH keys registered.</p>
    {/if}
    <div class="actions">
      <Button variant="primary" onclick={() => adding = true}>Add SSH key</Button>
    </div>
  {/if}
</section>

{#if adding || removing}
  <Modal title={removing ? 'Remove SSH key' : 'Add SSH key'} onclose={close}>
    <div class="fields">
      {#if removing}
        <p class="au-small">Remove <strong>{removing.name}</strong>? SSH servers will no longer receive this key from Authere.</p>
        <code class="au-code-sm">{removing.fingerprint}</code>
      {:else}
        <Input label="Key name" placeholder="Personal laptop" bind:value={name} disabled={busy} autofocus oninput={() => error = ''} />
        <div>
          <label for="ssh-key" class="au-nano au-fg-3">Public key</label>
          <textarea id="ssh-key" bind:value={publicKey} disabled={busy} oninput={() => error = ''}
            rows="5" placeholder="ssh-ed25519 AAAA…" spellcheck="false" autocomplete="off"
            aria-describedby="ssh-hint"></textarea>
          <p id="ssh-hint" class="au-small au-fg-3">Paste one line from your OpenSSH .pub file. Never share your private key. Comments are discarded.</p>
        </div>
      {/if}
      {#if inputError || error}<p class="au-small error" role="alert">{inputError || error}</p>{/if}
    </div>
    {#snippet actions()}
      <Button variant="ghost" disabled={busy} onclick={close}>Cancel</Button>
      <Button variant={removing ? 'danger' : 'primary'} disabled={removing ? busy : !canAdd} loading={busy} onclick={save}>
        {removing ? 'Remove SSH key' : 'Save key'}
      </Button>
    {/snippet}
  </Modal>
{/if}

<style>
  section, ul, li, .fields { display: flex; flex-direction: column; gap: var(--sp-3); }
  section, li { border: 1px solid var(--border-0); border-radius: var(--radius); }
  section { background: var(--bg-1); padding: var(--sp-5); gap: var(--sp-4); }
  h2 { margin-bottom: var(--sp-1); }
  ul { padding: 0; margin: 0; list-style: none; }
  li { padding: var(--sp-3); gap: var(--sp-1); }
  li, .fields { overflow-wrap: anywhere; }
  .actions { display: flex; justify-content: flex-end; gap: var(--sp-2); }
  textarea {
    display: block;
    width: 100%;
    margin: var(--sp-1) 0 var(--sp-2);
    padding: var(--sp-3);
    resize: vertical;
    color: var(--fg-1);
    background: var(--bg-2);
    border: 1px solid var(--border-1);
    border-radius: var(--radius);
    font: 13px 'IBM Plex Mono', monospace;
    overflow-wrap: anywhere;
  }
  textarea:focus { outline: 1px solid var(--border-focus); }
  .error { color: var(--danger); }
  @media (max-width: 639.98px) { textarea { font-size: 16px; } }
</style>
