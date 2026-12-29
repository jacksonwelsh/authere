<script lang="ts">
  import Icon from '../lib/components/Icon.svelte';
  import { onMount } from 'svelte';
  import { registerUser, validateInvite, ApiError } from '../lib/api';
  import AuthCard from '../lib/components/AuthCard.svelte';
  import Button from '../lib/components/Button.svelte';
  import Input from '../lib/components/Input.svelte';

  let username = $state('');
  let name = $state('');
  let email = $state('');
  let password = $state('');
  let confirmPassword = $state('');
  let inviteCode = $state('');
  let error = $state('');
  let loading = $state(false);
  let inviteCheck = $state<Promise<boolean> | null>(null);

  const passwordMismatch = $derived(
    confirmPassword.length > 0 && password !== confirmPassword
  );

  onMount(() => {
    inviteCode = new URLSearchParams(window.location.search).get('invite') ?? '';
    checkInvite();
  });

  function checkInvite() {
    inviteCheck = inviteCode
      ? validateInvite(inviteCode).then(result => result.valid).catch(() => false)
      : null;
  }

  async function handleSubmit(e: SubmitEvent) {
    e.preventDefault();
    if (loading || passwordMismatch) return;
    error = '';
    loading = true;
    try {
      const result = await registerUser({
        username,
        name,
        email: email || undefined,
        password,
        confirm_password: confirmPassword,
        invite_code: inviteCode || undefined,
      });
      sessionStorage.setItem('authere:registrationSuccess', '1');
      window.location.href = result.redirect_uri ?? '/account';
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.status === 429) {
          error = 'Too many registration attempts. Try again later.';
        } else if (err.status === 409) {
          error = 'Username is already taken.';
        } else if (err.status === 400) {
          error = err.message || 'Invalid input.';
        } else {
          error = `Registration failed (${err.status}).`;
        }
      } else {
        error = 'Network error. Check your connection.';
      }
    } finally {
      loading = false;
    }
  }
</script>

<AuthCard
  title="Create account"
  description="Choose a password with at least 12 characters."
  onsubmit={handleSubmit}
  {error}
>
  <Input
    label="Username"
    bind:value={username}
    autocomplete="username"
    autofocus
    placeholder="you"
  />
  <Input
    label="Full name"
    bind:value={name}
    autocomplete="name"
    placeholder="Jane Smith"
  />
  <Input
    label="Email"
    type="email"
    bind:value={email}
    autocomplete="email"
    placeholder="jane@example.com"
  />
  <Input
    label="Password"
    type="password"
    bind:value={password}
    autocomplete="new-password"
    placeholder="••••••••••••"
  />
  <Input
    label="Confirm password"
    type="password"
    bind:value={confirmPassword}
    autocomplete="new-password"
    placeholder="••••••••••••"
    error={passwordMismatch ? 'Passwords do not match' : ''}
  />
  <div class="invite-field">
    <Input
      label="Invitation code"
      bind:value={inviteCode}
      placeholder="Enter a code if invited"
      oninput={() => inviteCheck = null}
      onblur={checkInvite}
    />
    {#if inviteCheck}
      <span role="status" class="invite-status au-micro au-fg-3">
        {#await inviteCheck}
          <Icon name="circle-notch" /> Checking…
        {:then valid}
          {#if valid}
            <Icon name="check-circle" class="au-success" />
            <span class="au-success">Valid invitation</span>
          {:else}
            <Icon name="x-circle" class="au-danger" />
            <span class="au-danger">Invalid or expired</span>
          {/if}
        {/await}
      </span>
    {/if}
  </div>

  {#snippet actions()}
    <Button
      variant="primary"
      size="lg"
      type="submit"
      {loading}
      disabled={!username || !name || !password || !confirmPassword || passwordMismatch || loading}
    >
      Create account
    </Button>
  {/snippet}

  {#snippet footer()}
    Already have an account?
    <a href="/login">Sign in</a>
  {/snippet}
</AuthCard>

<style>
  .invite-field { display: flex; flex-direction: column; gap: var(--sp-1); }

  .invite-status {
    display: flex;
    align-items: center;
    gap: var(--sp-1);
    padding-left: var(--sp-1);
  }
</style>
