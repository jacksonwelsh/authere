<script lang="ts">
  import { ApiError, resetPassword } from '../lib/api';
  import AuthCard from '../lib/components/AuthCard.svelte';
  import Button from '../lib/components/Button.svelte';
  import Input from '../lib/components/Input.svelte';

  // Keep the secret in memory only and remove it from the current history entry.
  const token = window.location.hash.slice(1);
  if (token) history.replaceState(null, '', window.location.pathname);

  let password = $state('');
  let confirmation = $state('');
  let error = $state('');
  let loading = $state(false);
  let complete = $state(false);

  const mismatch = $derived(confirmation.length > 0 && password !== confirmation);
  const canSubmit = $derived(password.length >= 12 && password === confirmation && !loading);

  async function handleSubmit(event: SubmitEvent) {
    event.preventDefault();
    if (!canSubmit) return;
    loading = true;
    error = '';
    try {
      await resetPassword(token, password);
      password = confirmation = '';
      complete = true;
    } catch (err) {
      if (err instanceof ApiError && err.status === 400) {
        error = err.message;
      } else if (err instanceof ApiError && err.status === 429) {
        error = 'Too many attempts. Wait a minute and try again.';
      } else {
        error = 'Could not reset your password. Please try again.';
      }
    } finally {
      loading = false;
    }
  }
</script>

<!-- Opening another link in this tab changes only the fragment. Start with a fresh form. -->
<svelte:window onhashchange={() => window.location.reload()} />

<AuthCard
  title={complete ? 'Password updated' : 'Reset password'}
  description={complete
    ? 'You’ve been signed out of all sessions. Sign in with your new password.'
    : token
      ? 'Choose a new password with at least 12 characters.'
      : 'Open the full reset link from your administrator or ask for a new one.'}
  onsubmit={token && !complete ? handleSubmit : undefined}
  {error}
>
  <Input label="New password" type="password" autocomplete="new-password"
    bind:value={password} autofocus />
  <Input label="Confirm new password" type="password" autocomplete="new-password"
    bind:value={confirmation} error={mismatch ? 'Passwords do not match' : ''} />

  {#snippet actions()}
    <Button variant="primary" size="lg" type="submit" {loading} disabled={!canSubmit}>
      Reset password
    </Button>
  {/snippet}

  {#snippet footer()}
    <a href="/login">Sign in</a>
  {/snippet}
</AuthCard>
