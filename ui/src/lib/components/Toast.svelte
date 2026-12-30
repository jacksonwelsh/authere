<script lang="ts">
  import Icon from './Icon.svelte';
  export interface ToastItem {
    id: string;
    message: string;
    variant: 'success' | 'danger' | 'default';
  }

  interface Props { items: ToastItem[]; onremove: (id: string) => void; }
  let { items, onremove }: Props = $props();
</script>

<div class="toast-stack" aria-live="polite">
  {#each items as item (item.id)}
    <div class="toast toast-{item.variant}" role="status">
      {#if item.variant === 'success'}
        <Icon name="check-circle" />
      {:else if item.variant === 'danger'}
        <Icon name="warning-circle" />
      {:else}
        <Icon name="info" />
      {/if}
      <span class="au-small">{item.message}</span>
      <button class="dismiss" onclick={() => onremove(item.id)} aria-label="Dismiss">
        <Icon name="x" />
      </button>
    </div>
  {/each}
</div>

<style>
  .toast-stack {
    position: fixed;
    bottom: var(--sp-6);
    right: var(--sp-6);
    display: flex;
    flex-direction: column;
    gap: var(--sp-2);
    z-index: 200;
    max-width: min(440px, calc(100vw - 48px));
  }

  .toast {
    display: flex;
    align-items: center;
    gap: var(--sp-2);
    padding: var(--sp-2) var(--sp-3);
    border-radius: var(--radius);
    border: 1px solid var(--border-1);
    background: var(--bg-2);
    box-shadow: var(--shadow-raised);
    min-width: 240px;
    animation: slideUp var(--duration-default) var(--ease-out);
  }

  .toast-success { border-color: rgba(16,185,129,0.3); color: var(--success); }
  .toast-danger  { border-color: rgba(239,68,68,0.3);  color: var(--danger); }
  .toast-default { color: var(--fg-2); }

  .toast span { color: var(--fg-2); flex: 1; overflow-wrap: anywhere; }
  @media (max-width: 639.98px) {
    .toast-stack {
      inset: var(--sp-3) var(--sp-3) auto;
      max-width: none;
    }
  }

  /* Keep the drawer's header and footer controls usable during consecutive edits. */
  :global(body:has(.overlay.drawer)) .toast-stack {
    right: auto;
    left: var(--sp-6);
  }
  @media (max-width: 959.98px) {
    :global(body:has(.overlay.drawer)) .toast-stack {
      inset: var(--sp-2) var(--sp-14) auto auto;
      max-width: calc(100vw - var(--sp-14) * 2);
    }
    :global(body:has(.drawer .modal-header .btn)) .toast-stack {
      inset-inline: var(--sp-3) auto;
      max-width: calc(100vw - 160px);
    }
    .toast { min-width: 0; }
  }

  .dismiss {
    background: none; border: none; color: var(--fg-4);
    cursor: pointer; padding: 2px; display: flex; align-items: center;
    border-radius: var(--radius);
  }
  .dismiss:hover { color: var(--fg-2); }

  @keyframes slideUp { from { opacity: 0; transform: translateY(8px); } }
</style>
