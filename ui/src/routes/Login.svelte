<script lang="ts">
  import Icon from '../lib/components/Icon.svelte';
  import { login, lookupForwardApp, ApiError } from '../lib/api';
  import { sanitizeLoginRedirect } from '../lib/redirect';
  import AuthCard from '../lib/components/AuthCard.svelte';
  import Button from '../lib/components/Button.svelte';
  import Input from '../lib/components/Input.svelte';
  import { supportsPasskeys, signInWithPasskey, passkeyError } from '../lib/passkeys';

  const passkeysSupported = supportsPasskeys();
  let passkeyLoading = $state(false);

  let username = $state('');
  let password = $state('');
  let totpCode = $state('');
  let mfaRequired = $state(false);
  let error = $state('');
  let loading = $state(false);
  let appName = $state<string | null>(null);

  const rawRedirect = new URLSearchParams(window.location.search).get('redirect_uri') ?? '/';

  const redirectUri = sanitizeLoginRedirect(rawRedirect, window.location.origin);

  // When forward auth bounces a user here, the redirect_uri looks like
  // /api/auth/forward-redirect?redirect_uri=https%3A%2F%2Fapp.example.com%2F...
  // Pull the inner URL so we can ask the server which app it belongs to.
  function extractForwardTarget(raw: string): string | null {
    const prefix = '/api/auth/forward-redirect?';
    if (!raw.startsWith(prefix)) return null;
    const params = new URLSearchParams(raw.slice(prefix.length));
    return params.get('redirect_uri');
  }

  const forwardTarget = extractForwardTarget(redirectUri);
  if (forwardTarget) {
    lookupForwardApp(forwardTarget)
      .then(result => { if (result) appName = result.name; })
      .catch(() => { /* The app name is optional. */ });
  }

  function parseErrorCode(body: string): string | null {
    try {
      const parsed = JSON.parse(body);
      return typeof parsed.error === 'string' ? parsed.error : null;
    } catch {
      return null;
    }
  }

  async function handlePasskey() {
    if (loading) return;
    error = '';
    loading = true;
    passkeyLoading = true;
    try {
      await signInWithPasskey();
      window.location.href = redirectUri;
    } catch (err) {
      error = passkeyError(err);
    } finally {
      loading = false;
      passkeyLoading = false;
    }
  }

  async function handleSubmit(e: SubmitEvent) {
    e.preventDefault();
    if (loading) return;
    error = '';
    loading = true;
    try {
      await login(username, password, mfaRequired ? totpCode : undefined);
      window.location.href = redirectUri;
    } catch (err) {
      if (err instanceof ApiError) {
        const code = parseErrorCode(err.message);
        if (err.status === 429) {
          error = 'Too many attempts. Wait a minute and try again.';
        } else if (err.status === 401 && code === 'mfa_required') {
          mfaRequired = true;
          error = '';
          totpCode = '';
        } else if (err.status === 401 && code === 'invalid_totp') {
          error = 'That code did not match. Try again — codes rotate every 30 seconds.';
          totpCode = '';
        } else if (err.status === 401) {
          // Password was wrong — reset MFA state in case this retry used a stale code.
          mfaRequired = false;
          totpCode = '';
          error = 'Username or password is incorrect.';
        } else {
          error = `Sign-in failed (${err.status}).`;
        }
      } else {
        error = 'Network error. Check your connection.';
      }
    } finally {
      loading = false;
    }
  }
</script>

{#snippet passkey()}
  <Button
    variant={mfaRequired ? 'secondary' : 'primary'}
    size="lg"
    onclick={handlePasskey}
    loading={passkeyLoading}
    disabled={loading}
  >
    {#if !passkeyLoading}<Icon name="key" />{/if}
    Sign in with a passkey
  </Button>
{/snippet}

<AuthCard
  title={mfaRequired ? 'Verify your identity' : 'Sign in'}
  description={appName ? `Sign in to continue to ${appName}.` : undefined}
  onsubmit={handleSubmit}
  {error}
>
  {#if !mfaRequired}
    {#if passkeysSupported}
      <div class="passkey">{@render passkey()}</div>
    {/if}
    <Input
      label="Username"
      bind:value={username}
      autocomplete="username"
      autofocus
      placeholder="you"
    />
    <Input
      label="Password"
      type="password"
      bind:value={password}
      autocomplete="current-password"
      placeholder="••••••••••••"
    />
  {:else}
    <p class="au-small au-fg-3">
      Enter the 6-digit code from your authenticator app, or a recovery code if you've
      lost your device.
    </p>
    <Input
      label="Authentication code"
      bind:value={totpCode}
      autocomplete="one-time-code"
      autofocus
      placeholder="123456"
    />
  {/if}

  {#snippet actions()}
    {#if !mfaRequired}
      <Button variant={passkeysSupported ? 'secondary' : 'primary'} size="lg" type="submit"
        loading={loading && !passkeyLoading} disabled={!username || !password || loading}>
        Sign in
      </Button>
    {:else}
      <Button variant="primary" size="lg" type="submit" loading={loading && !passkeyLoading} disabled={!totpCode || loading}>
        Verify
      </Button>
      {#if passkeysSupported}{@render passkey()}{/if}
    {/if}
  {/snippet}
</AuthCard>

<style>
  .passkey { margin-bottom: var(--sp-3); }
</style>
