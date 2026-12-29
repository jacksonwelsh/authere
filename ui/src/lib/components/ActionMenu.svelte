<script lang="ts">
  import Icon from './Icon.svelte';
  import { on } from 'svelte/events';

  interface Props {
    label?: string;
    align?: 'left' | 'right';
    children: import('svelte').Snippet<[{ close: () => void }]>;
  }
  let { label = 'Actions', align = 'right', children }: Props = $props();

  let open = $state(false);
  let triggerEl: HTMLButtonElement | undefined = $state();
  let menuEl: HTMLDivElement | undefined = $state();

  function close() {
    open = false;
    triggerEl?.focus();
  }

  function toggle() {
    open = !open;
  }

  function dismissOutside(e: Event) {
    const target = e.target as Node | null;
    if (!target) return;
    if (menuEl?.contains(target) || triggerEl?.contains(target)) return;
    open = false;
  }

  function onKeydown(e: KeyboardEvent) {
    if (e.key === 'Escape') {
      e.stopPropagation();
      close();
    }
  }

  // Only the open menu needs to listen for dismissal or measure available space.
  $effect(() => {
    const trigger = triggerEl;
    const menu = menuEl;
    if (!open || !trigger || !menu) return;

    const place = () => {
      const { top, bottom } = trigger.getBoundingClientRect();
      // The scrolling content starts below the top bar on tablets and phones.
      const contentTop = trigger.closest('main')?.getBoundingClientRect().top ?? 0;
      const above = top - Math.max(0, contentTop) - 12;
      const below = window.innerHeight - bottom - 12;
      const flip = below < menu.scrollHeight && above > below;
      menu.style.top = flip ? 'auto' : 'calc(100% + 4px)';
      menu.style.bottom = flip ? 'calc(100% + 4px)' : 'auto';
      menu.style.maxHeight = `${Math.max(0, flip ? above : below)}px`;
    };
    place();
    const off = [
      on(window, 'click', dismissOutside),
      on(window, 'focusin', dismissOutside),
      on(window, 'keydown', onKeydown),
      on(window, 'resize', place),
    ];
    return () => off.forEach(remove => remove());
  });

  // Auto-close when any button inside the menu is clicked.
  function onMenuClick(e: MouseEvent) {
    const btn = (e.target as HTMLElement | null)?.closest('button');
    if (btn && menuEl?.contains(btn)) {
      close();
    }
  }
</script>

<div class="action-menu">
  <button
    type="button"
    class="trigger"
    aria-label={label}
    aria-haspopup="menu"
    aria-expanded={open}
    bind:this={triggerEl}
    onclick={toggle}
    data-testid="action-menu-trigger"
  >
    <Icon name="dots-three-vertical" />
  </button>
  {#if open}
    <!-- svelte-ignore a11y_click_events_have_key_events a11y_no_static_element_interactions -->
    <div
      class="menu"
      class:align-left={align === 'left'}
      role="menu"
      tabindex="-1"
      bind:this={menuEl}
      onclick={onMenuClick}
      data-testid="action-menu"
    >
      {@render children({ close })}
    </div>
  {/if}
</div>

<style>
  .action-menu {
    position: relative;
    display: inline-flex;
    vertical-align: middle;
  }

  .trigger {
    width: 36px;
    height: 36px;
    background: none;
    border: none;
    color: var(--fg-3);
    cursor: pointer;
    border-radius: var(--radius);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    font-size: 18px;
  }
  .trigger:hover, .trigger[aria-expanded="true"] { background: var(--bg-3); color: var(--fg-1); }

  .menu {
    position: absolute;
    right: 0;
    z-index: 50;
    min-width: 160px;
    overflow-y: auto;
    background: var(--bg-2);
    border: 1px solid var(--border-1);
    border-radius: var(--radius);
    box-shadow: var(--shadow-raised);
    padding: var(--sp-1);
    display: flex;
    flex-direction: column;
    gap: 2px;
    animation: fadeIn var(--duration-micro) var(--ease-out);
  }

  .menu.align-left { right: auto; left: 0; }

  /* Stretch all ghost buttons inside the menu. */
  .menu :global(.btn) {
    width: 100%;
    min-height: 36px;
    justify-content: flex-start;
  }

  @keyframes fadeIn { from { opacity: 0; transform: translateY(-4px); } }
</style>
