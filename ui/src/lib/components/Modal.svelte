<script lang="ts">
  import Icon from './Icon.svelte';
  import { onMount, untrack } from 'svelte';

  interface Props {
    title: string;
    onclose: () => void;
    children: import('svelte').Snippet;
    headerAction?: import('svelte').Snippet;
    actions?: import('svelte').Snippet;
    width?: number;
    drawer?: boolean;
    onback?: () => void;
  }
  let { title, onclose, children, headerAction, actions, width, drawer = false, onback }: Props = $props();
  let dialog: HTMLDivElement;
  let body: HTMLDivElement;
  const titleId = $props.id();

  function tabStops() {
    const controls = dialog.querySelectorAll<HTMLElement>(
      'button, input, select, textarea, a[href], summary, [tabindex]'
    );
    return Array.from(controls).filter(el =>
      el.tabIndex >= 0 && !el.matches(':disabled') && !el.closest('[hidden], [inert]') &&
      el.checkVisibility?.({ visibilityProperty: true }) !== false
    );
  }

  onMount(() => {
    const opener = document.activeElement;
    return () => {
      if (opener instanceof HTMLElement && opener.isConnected) opener.focus({ preventScroll: true });
    };
  });

  // A drawer can swap between a summary and a form without mounting another dialog.
  $effect(() => {
    title;
    untrack(() => {
      body.scrollTop = 0;
      const stops = tabStops();
      const control = stops.find(el => body.contains(el));
      (control?.matches('input:not([readonly]), textarea, select') ? control : stops[0])?.focus({ preventScroll: true });
    });
  });

  function onkeydown(e: KeyboardEvent) {
    if (e.defaultPrevented || (e.key !== 'Escape' && e.key !== 'Tab')) return;
    const dialogs = document.querySelectorAll('[role="dialog"][aria-modal="true"]');
    if (dialogs[dialogs.length - 1] !== dialog) return;
    if (e.key === 'Escape') return (onback ?? onclose)();

    // Controls can be replaced or disabled while a request is in flight.
    const stops = tabStops();
    const first = stops[0];
    const last = stops[stops.length - 1];
    if (!dialog.contains(document.activeElement) || document.activeElement === (e.shiftKey ? first : last)) {
      e.preventDefault();
      (e.shiftKey ? last : first)?.focus();
    }
  }
</script>

<svelte:window onkeydown={onkeydown} />

<div class="overlay" class:drawer role="presentation" onclick={(e) => { if (e.target === e.currentTarget) onclose(); }}>
  <div
    bind:this={dialog}
    class="modal"
    style:--dialog-width={width ? `${width}px` : undefined}
    role="dialog"
    aria-modal="true"
    aria-labelledby={titleId}
  >
    <div class="modal-header">
      {#if onback}
        <button class="close-btn" onclick={onback} aria-label="Back">
          <Icon name="caret-left" />
        </button>
      {/if}
      <h2 id={titleId} class="au-h4">{title}</h2>
      {@render headerAction?.()}
      <button class="close-btn" onclick={onclose} aria-label="Close">
        <Icon name="x" />
      </button>
    </div>
    <div class="modal-body" bind:this={body}>
      {@render children()}
    </div>
    {#if actions}
      <div class="modal-actions">
        {@render actions()}
      </div>
    {/if}
  </div>
</div>

<style>
  .overlay {
    position: fixed;
    inset: 0;
    background: rgba(0,0,0,0.6);
    display: flex;
    align-items: center;
    justify-content: center;
    z-index: 100;
    animation: fadeIn var(--duration-default) var(--ease-out);
  }

  .modal {
    background: var(--bg-2);
    border: 1px solid var(--border-1);
    border-radius: var(--radius);
    box-shadow: var(--shadow-raised);
    width: var(--dialog-width, 480px);
    overflow-wrap: anywhere;
    max-width: calc(100vw - 32px);
    display: flex;
    flex-direction: column;
    max-height: calc(100vh - 32px);
    animation: slideIn var(--duration-default) var(--ease-out);
  }

  .modal-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: var(--sp-4) var(--sp-4) 0;
    flex-shrink: 0;
  }
  .drawer { overflow: clip; justify-content: flex-end; background: rgba(0,0,0,0.36); }
  .drawer .modal {
    height: 100dvh;
    max-height: 100dvh;
    border-radius: 0;
    background: var(--bg-1);
    animation: none;
  }
  .drawer .modal-header {
    gap: var(--sp-2);
    padding: var(--sp-3) var(--sp-4);
    border-bottom: 1px solid var(--border-1);
  }
  .drawer h2 { flex: 1; }
  .drawer .close-btn { min-height: 32px; min-width: 32px; justify-content: center; }
  .drawer .modal-body { overscroll-behavior: contain; }
  .modal-actions:empty { display: none; }
  @media (prefers-reduced-motion: no-preference) {
    .drawer .modal { animation: slideFromRight var(--duration-default) var(--ease-out); }
  }
  @keyframes slideFromRight { from { transform: translateX(24px); } }
  @media (pointer: coarse) {
    .drawer .close-btn { min-height: 44px; min-width: 44px; }
  }

  .modal-body {
    padding: var(--sp-4);
    overflow-y: auto;
    flex: 1;
    min-height: 0;
  }

  .modal-actions {
    display: flex;
    justify-content: flex-end;
    gap: var(--sp-2);
    padding: var(--sp-3) var(--sp-4);
    border-top: 1px solid var(--border-0);
    background: var(--bg-1);
    flex-shrink: 0;
  }

  .close-btn {
    flex-shrink: 0;
    background: none;
    border: none;
    color: var(--fg-4);
    cursor: pointer;
    padding: var(--sp-1);
    border-radius: var(--radius);
    font-size: 16px;
    display: flex;
    align-items: center;
  }
  .close-btn:hover { background: var(--bg-3); color: var(--fg-2); }

  @keyframes fadeIn { from { opacity: 0; } }
  @keyframes slideIn { from { opacity: 0; transform: translateY(-8px); } }

  /* Full-screen sheet on phones — maximises form room and keeps actions above keyboard.
     100dvh (dynamic viewport height) tracks mobile Safari's collapsing URL bar,
     so the action row lines up with the visible viewport bottom instead of being
     hidden underneath the address-bar pill. env(safe-area-inset-bottom) adds
     padding past the home indicator on devices that have one. */
  @media (max-width: 639.98px) {
    .overlay {
      align-items: flex-start;
      justify-content: center;
    }

    .modal {
      width: 100%;
      max-width: none;
      height: 100dvh;
      max-height: 100dvh;
      border: none;
      border-radius: 0;
      overflow-x: hidden;
      animation: slideInSheet var(--duration-default) var(--ease-out);
    }

    .modal-header {
      padding: var(--sp-3);
      border-bottom: 1px solid var(--border-0);
    }

    .modal-body {
      padding: var(--sp-4) var(--sp-3);
      overflow-x: hidden;
    }

    .modal-actions {
      padding: var(--sp-3);
      padding-bottom: max(var(--sp-3), env(safe-area-inset-bottom));
    }

    .modal-actions :global(> *) {
      flex: 1;
      min-width: 0;
      white-space: normal;
      height: auto;
      min-height: 44px;
      padding: var(--sp-2);
      line-height: 1.3;
    }
  }

  @keyframes slideInSheet { from { opacity: 0; transform: translateY(16px); } }
</style>
