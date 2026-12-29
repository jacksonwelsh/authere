<script lang="ts">
  import { updateMe, type Me, type User } from '../lib/api';
  import PageHeader from '../lib/components/PageHeader.svelte';
  import Button from '../lib/components/Button.svelte';
  import Input from '../lib/components/Input.svelte';
  import { toasts } from '../lib/toast.svelte';

  interface Props {
    me: Me;
    onupdated?: (user: User) => void;
  }
  let { me, onupdated }: Props = $props();

  let name = $derived(me.name ?? '');
  let username = $derived(me.username ?? '');
  let email = $derived(me.email ?? '');
  let saving = $state(false);

  async function handleSave() {
    if (saving) return;
    saving = true;
    try {
      const updated = await updateMe({ name, username, email: email || null });
      onupdated?.(updated);
      toasts.success('Profile updated.');
    } catch (err: any) {
      toasts.error(`Failed to update: ${err.message}`);
    } finally {
      saving = false;
    }
  }
</script>

<div class="au-page au-stack">
  <PageHeader title="Account" description="Manage your profile" />

  <form class="au-panel" onsubmit={(e) => { e.preventDefault(); handleSave(); }}>
    <h2 class="au-h4">Profile</h2>
    <div class="au-form">
      <Input label="Full name" bind:value={name} placeholder="Jane Smith" />
      <Input label="Username" bind:value={username} placeholder="jane" />
      <Input label="Email" type="email" bind:value={email} placeholder="jane@example.com" />
    </div>
    <div class="form-actions">
      <Button type="submit" variant="primary" loading={saving} disabled={!name || !username || saving}>
        Save changes
      </Button>
    </div>
  </form>

  <div class="au-panel">
    <h2 class="au-h4">Security</h2>
    <p class="au-small au-fg-3">Manage your passwords, two-factor authentication, and other sign-in methods.</p>
    <div class="form-actions">
      <Button variant="secondary" href="/credentials">
        Manage credentials
      </Button>
    </div>
  </div>
</div>

<style>
  .form-actions {
    display: flex;
    justify-content: flex-end;
  }
</style>
