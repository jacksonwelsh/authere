<script lang="ts">
  import { tick } from 'svelte';
  import type { Role } from '../api';
  import Icon from './Icon.svelte';

  let { roles, selected = $bindable(), disabled = false }: {
    roles: Role[];
    selected: string[];
    disabled?: boolean;
  } = $props();

  const listId = $props.id();
  let input: HTMLInputElement;
  let search: HTMLDivElement;
  let query = $state('');
  let open = $state(false);
  let active = $state(-1);
  const expanded = $derived(open && !disabled);

  // Existing rules may use names. An ID always wins if it is also a role name.
  const byId = $derived(new Map(roles.map(role => [role.id, role])));
  const byName = $derived(new Map(roles.map(role => [role.name, role])));
  const chosen = $derived(selected.map(entry => byId.get(entry) ?? byName.get(entry)));
  const chosenIds = $derived(new Set(chosen.map(role => role?.id)));
  const available = $derived(roles.filter(role => !chosenIds.has(role.id)));
  const term = $derived(query.trim().toLowerCase());
  const matches = $derived(available.filter(role => role.name.toLowerCase().includes(term) ||
    role.description?.toLowerCase().includes(term)));

  function show() {
    if (disabled) return;
    open = true;
    active = -1;
  }

  function dismiss() {
    open = false;
    active = -1;
    query = '';
  }

  function add(role: Role) {
    if (disabled || chosenIds.has(role.id)) return;
    selected = [...selected, role.id];
    input.focus();
    dismiss();
  }

  function remove(index: number) {
    selected = selected.filter((_, i) => i !== index);
    input.focus();
  }

  async function onkeydown(event: KeyboardEvent) {
    if (disabled || event.isComposing) return;
    if (event.key === 'Enter' || (event.key === 'Escape' && expanded)) {
      // The surrounding drawer has its own Escape handler and submit action.
      event.preventDefault();
      event.stopPropagation();
      if (event.key === 'Escape') return dismiss();
      if (!expanded) return;
      if (matches[active]) return add(matches[active]);
      if (term) {
        const role = matches.length === 1 ? matches[0] : matches.find(item => item.name.toLowerCase() === term);
        if (role) add(role);
      }
    } else if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault();
      open = true;
      if (!matches.length) return;
      if (event.key === 'ArrowDown') active = (active + 1) % matches.length;
      else active = active <= 0 ? matches.length - 1 : active - 1;
      await tick();
      document.getElementById(`${listId}-${active}`)?.scrollIntoView({ block: 'nearest' });
    }
  }

  // Keep the search and its inline results together inside scrolling drawers.
  $effect(() => {
    if (expanded) search.scrollIntoView({ block: 'nearest' });
  });
</script>

<div class="role-picker">
  {#if selected.length}
    <ul aria-label="Selected roles">
      {#each selected as entry, index}
        {@const role = chosen[index]}
        <li>
          <div class="role">
            <span class="au-small font-medium">{role?.name ?? entry}</span>
            {#if !role}
              <span class="au-micro au-fg-3">Unknown role</span>
            {:else if role.description}
              <span class="au-micro au-fg-3">{role.description}</span>
            {/if}
          </div>
          <button type="button" class="remove" aria-label="Remove {role?.name ?? entry}"
            {disabled} onclick={() => remove(index)}>
            <Icon name="x" />
          </button>
        </li>
      {/each}
    </ul>
  {/if}

  <div bind:this={search}>
    <div class="search">
      <Icon name="magnifying-glass" />
      <input class="au-input" bind:this={input} bind:value={query} {disabled}
        role="combobox" aria-label="Find a role" placeholder="Find a role" autocomplete="off"
        aria-expanded={expanded} aria-autocomplete="list" aria-controls={expanded ? listId : undefined}
        aria-activedescendant={expanded && matches[active] ? `${listId}-${active}` : undefined}
        onfocus={show} onclick={show} oninput={show} onblur={dismiss} {onkeydown} />
    </div>
    {#if expanded}
      <div role="listbox" id={listId} aria-label="Available roles">
        {#each matches as role, index (role.id)}
          <button type="button" tabindex="-1" role="option" aria-selected={active === index}
            id="{listId}-{index}" aria-label={role.name} class="role"
            onmousedown={event => event.preventDefault()} onclick={() => add(role)}>
            <span class="au-small">{role.name}</span>
            {#if role.description}
              <span class="au-micro au-fg-3">{role.description}</span>
            {/if}
          </button>
        {/each}
      </div>
      {#if matches.length === 0}
        <p role="status" class="au-small au-fg-3">
          {#if !roles.length}No roles available.{:else if !available.length}All roles selected.{:else}No matching roles.{/if}
        </p>
      {/if}
    {/if}
  </div>
</div>

<style>
  .role-picker { display: grid; grid-template-columns: minmax(0, 1fr); gap: var(--sp-2); }
  li { display: flex; align-items: center; justify-content: space-between; gap: var(--sp-2); padding-block: var(--sp-1); }
  li + li { border-top: 1px solid var(--border-0); }
  .role { display: flex; flex-direction: column; min-width: 0; overflow-wrap: anywhere; }
  button { background: none; border: 0; color: var(--fg-1); cursor: pointer; }
  .remove {
    display: grid;
    place-items: center;
    flex-shrink: 0;
    width: 32px;
    height: 32px;
    border-radius: var(--radius);
    color: var(--fg-3);
    font-size: 15px;
  }
  .remove:disabled { opacity: 0.5; cursor: not-allowed; }
  .search { display: flex; align-items: center; position: relative; }
  .search :global(.au-icon) { position: absolute; left: 10px; font-size: 16px; color: var(--fg-4); }
  input { padding-left: var(--sp-8); }
  [role="listbox"]:not(:empty) {
    margin-top: var(--sp-1);
    max-height: min(180px, 30dvh);
    overflow-y: auto;
    background: var(--bg-2);
    border: 1px solid var(--border-1);
    border-radius: var(--radius);
  }
  [role="option"] { width: 100%; padding: 6px var(--sp-3); text-align: left; }
  button:hover:not(:disabled), [aria-selected="true"] { background: var(--bg-4); color: var(--fg-1); }
  [aria-selected="true"] { outline: 1px solid var(--focus-ring); outline-offset: -1px; }
  p { padding: var(--sp-2) 0; }
  @media (pointer: coarse) {
    button { min-height: 44px; justify-content: center; }
    .remove { width: 44px; }
  }
</style>
