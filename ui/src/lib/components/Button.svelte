<script lang="ts">
  import Icon from './Icon.svelte';
  interface Props {
    variant?: 'primary' | 'secondary' | 'ghost' | 'danger';
    size?: 'sm' | 'md' | 'lg';
    disabled?: boolean;
    loading?: boolean;
    type?: 'button' | 'submit' | 'reset';
    form?: string;
    href?: string;
    onclick?: (e: MouseEvent) => void;
    children: import('svelte').Snippet;
  }
  let { variant = 'secondary', size = 'md', disabled = false, loading = false, type = 'button', form, href, onclick, children }: Props = $props();
</script>

{#if href && !disabled && !loading}
  <a {href} class="btn btn-{variant} btn-{size}" {onclick}>{@render children()}</a>
{:else}
  <button
    {type}
    {form}
    disabled={disabled || loading}
    class="btn btn-{variant} btn-{size}"
    class:loading
    {onclick}
    aria-busy={loading}
  >
    {#if loading}
      <Icon name="circle-notch" />
    {/if}
    {@render children()}
  </button>
{/if}

<style>
  .btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: var(--sp-1);
    border-radius: var(--radius);
    font-family: inherit;
    font-size: 13px;
    font-weight: 500;
    text-decoration: none;
    cursor: pointer;
    border: 1px solid transparent;
    white-space: nowrap;
    transition: background var(--duration-micro) var(--ease-out),
                border-color var(--duration-micro) var(--ease-out),
                color var(--duration-micro) var(--ease-out);
    line-height: 1;
  }

  .btn-sm { height: 26px; padding: 0 var(--sp-2); font-size: 12px; }
  .btn-md { height: 32px; padding: 0 var(--sp-3); }
  .btn-lg { height: 40px; padding: 0 var(--sp-4); font-size: 14px; }

  /* Comfortable tap targets on touch. */
  @media (max-width: 639.98px) {
    .btn-sm { height: 36px; padding: 0 var(--sp-3); font-size: 13px; }
    .btn-md { height: 44px; padding: 0 var(--sp-4); font-size: 14px; }
    .btn-lg { height: 48px; font-size: 15px; }
  }

  .btn-primary {
    background: var(--accent-fill);
    color: var(--fg-0);
  }
  .btn-primary:hover:not(:disabled) { background: var(--accent-hover); }
  .btn-primary:active:not(:disabled) { background: var(--accent-pressed); }

  .btn-secondary {
    background: var(--bg-3);
    color: var(--fg-2);
    border-color: var(--border-1);
  }
  .btn-secondary:hover:not(:disabled) { background: var(--bg-4); color: var(--fg-1); }
  .btn-secondary:active:not(:disabled) { background: var(--slate-4); }

  .btn-ghost {
    background: transparent;
    color: var(--fg-3);
    border-color: transparent;
  }
  .btn-ghost:hover:not(:disabled) { background: var(--bg-3); color: var(--fg-2); }

  .btn-danger {
    background: var(--danger-fill);
    color: var(--fg-0);
  }
  .btn-danger:hover:not(:disabled) { background: var(--danger-hover); }
  .btn-danger:active:not(:disabled) { background: var(--danger-pressed); }

  .btn:disabled, .btn.loading {
    opacity: 0.45;
    cursor: not-allowed;
  }
</style>
