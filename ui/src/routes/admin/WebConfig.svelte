<script lang="ts">
  import type { Application } from '../../lib/api';
  import { toasts } from '../../lib/toast.svelte';
  import Icon from '../../lib/components/Icon.svelte';
  import Button from '../../lib/components/Button.svelte';

  let { app, clientSecret }: { app: Application; clientSecret?: string } = $props();

  function guessHostname(pattern: string | null): string | null {
    if (!pattern) return null;
    let s = pattern.trim();
    if (s.startsWith('^')) s = s.slice(1);
    if (s.endsWith('$')) s = s.slice(0, -1);
    s = s.replace(/\\\./g, '.');
    if (/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/i.test(s) && s.includes('.')) return s;
    return null;
  }

  function buildCaddySnippet(app: Application): string {
    // The browser knows the public issuer, not the internal auth listener.
    // An explicit placeholder avoids an extra proxy hop rewriting auth metadata.
    const upstreamHost = 'AUTHERE_INTERNAL_HOST:3000';
    const host = guessHostname(app.host_pattern) ?? 'your-app.example.com';
    const patternComment = `# host_pattern: ${app.host_pattern}`;
    const pathComment = app.path_prefix ? `\n    # path_prefix: ${app.path_prefix}` : '';

    return `# Use a direct Authere upstream; extra proxy hops must preserve X-Forwarded-Host.
${patternComment}${pathComment}
${host} {
    route {
        reverse_proxy /.authere/* ${upstreamHost} {
            header_up X-Authere-Target-Host {http.request.host}
        }

        forward_auth ${upstreamHost} {
            uri /api/auth/verify
            copy_headers X-Auth-User X-Auth-Username X-Auth-Roles X-Auth-Email
        }
        reverse_proxy YOUR_UPSTREAM:8080
    }
}`;
  }

  function buildOidcConfigText(app: Application): string {
    const origin = window.location.origin;
    const lines = [
      `# OIDC configuration for ${app.name}`,
      `issuer = ${origin}`,
      `discovery_url = ${origin}/.well-known/openid-configuration`,
      `jwks_uri = ${origin}/.well-known/jwks.json`,
      `authorization_endpoint = ${origin}/oauth/authorize`,
      `token_endpoint = ${origin}/oauth/token`,
      `userinfo_endpoint = ${origin}/oauth/userinfo`,
      `end_session_endpoint = ${origin}/oauth/end_session`,
      `client_id = ${app.oidc_client_id ?? ''}`,
      `id_token_signed_response_alg = ${app.oidc_es256 ? 'ES256' : 'EdDSA'}`,
    ];
    if (app.oidc_redirect_uris.length) {
      lines.push(`redirect_uris = ${app.oidc_redirect_uris.join(', ')}`);
    }
    lines.push('scopes = openid profile email roles');
    return lines.join('\n');
  }

  const config = $derived(app.app_type === 'oidc' ? buildOidcConfigText(app) : buildCaddySnippet(app));

  export async function copyConfig() {
    try {
      await navigator.clipboard.writeText(config);
      toasts.success('Copied.');
    } catch {
      toasts.error('Could not copy to clipboard.');
    }
  }

  async function copyClientSecret() {
    if (!clientSecret) return;
    try {
      await navigator.clipboard.writeText(clientSecret);
      toasts.success('Client secret copied.');
    } catch {
      toasts.error('Could not copy to clipboard.');
    }
  }
</script>

<div class="config-body">
  {#if app.app_type === 'oidc'}
    {#if clientSecret}
      <div class="secret-box">
        <p class="au-small au-fg-1">
          <Icon name="warning" />
          Copy the client secret now — it will not be shown again.
        </p>
        <pre class="snippet secret-snippet au-code-sm"><code>{clientSecret}</code></pre>
        <Button size="sm" variant="primary" onclick={copyClientSecret}>
          <Icon name="copy" /> Copy client secret
        </Button>
      </div>
    {/if}
    <p class="au-small au-fg-3">
      Use the discovery URL to configure {app.name}. The redirect URI must match a registered address exactly.
    </p>
    <pre class="snippet au-code-sm"><code>{config}</code></pre>
    <p class="au-micro au-fg-4">
      Use the authorization code flow with PKCE (S256). Verify {app.oidc_es256 ? 'ES256' : 'EdDSA'} ID token signatures with the keys at
      <span class="au-mono">/.well-known/jwks.json</span>.
    </p>
  {:else}
    <p class="au-small au-fg-3">
      Add this to your Caddyfile for {app.name}. Check the hostname and replace
      <span class="au-mono">AUTHERE_INTERNAL_HOST:3000</span> and <span class="au-mono">YOUR_UPSTREAM:8080</span>
      with the addresses of Authere and your app.
    </p>
    <pre class="snippet au-code-sm"><code>{config}</code></pre>
    <p class="au-micro au-fg-4">
      Unauthenticated requests are automatically redirected to authere's login page.
      After signing in, users are sent back to the original URL. Make sure
      <span class="au-mono">AUTHERE_ORIGIN</span> is set on the server.
    </p>
  {/if}
</div>

<style>
  .config-body { display: flex; flex-direction: column; gap: var(--sp-3); }
  .snippet {
    background: var(--bg-1);
    border: 1px solid var(--border-0);
    border-radius: var(--radius);
    padding: var(--sp-3);
    margin: 0;
    overflow-x: auto;
    color: var(--fg-2);
    white-space: pre;
  }
  .secret-box {
    display: flex;
    flex-direction: column;
    gap: var(--sp-2);
    padding: var(--sp-3);
    border: 1px solid var(--accent);
    background: var(--accent-subtle);
    border-radius: var(--radius);
  }
  .secret-snippet { font-weight: 500; }
</style>
