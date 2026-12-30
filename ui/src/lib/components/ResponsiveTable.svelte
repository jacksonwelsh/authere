<script lang="ts" generics="T">
  import { innerWidth } from 'svelte/reactivity/window';
  import ActionMenu from './ActionMenu.svelte';

  interface Column {
    key: string;
    label: string;
    // Optional CSS class applied to the desktop <th>/<td> for that column.
    thClass?: string;
    tdClass?: string;
  }

  interface Props {
    columns: Column[];
    items: T[];
    getKey: (item: T) => string | number;
    /** Accessible label for the table (used by the card list's aria-label too). */
    label?: string;
    /** Give the whole row the same click target as its primary, keyboard-accessible button. */
    rowButton?: string;
    /** Renders a single cell's value for a given column. */
    cell: import('svelte').Snippet<[{ item: T; column: Column }]>;
    /** Inline when space permits, otherwise behind a per-row action menu. */
    actions?: import('svelte').Snippet<[{ item: T }]>;
    /** Per-row override — return false to suppress the action slot for specific rows. */
    hasActions?: (item: T) => boolean;
    /** Rendered when items is empty. */
    empty?: import('svelte').Snippet;
  }
  let { columns, items, getKey, label = 'Data', rowButton, cell, actions, hasActions, empty }: Props = $props();

  // Only mount one set of cells and controls, even in long directories.
  const cards = $derived((innerWidth.current ?? 640) < 640);
  // The navigation rail changes the usable width independently of the viewport.
  let tableWidth = $state(0);
  const compact = $derived(tableWidth > 0 && tableWidth < 880);

  function activateRow(event: MouseEvent) {
    if (!rowButton || !(event.target instanceof Element) ||
        event.target.closest('button, a, input, select, textarea') || window.getSelection()?.toString()) return;
    const button = event.target.closest('tr, li')?.querySelector<HTMLButtonElement>(rowButton);
    button?.focus({ preventScroll: true });
    button?.click();
  }

  function shouldShowActions(item: T): boolean {
    if (!actions) return false;
    if (hasActions) return hasActions(item);
    return true;
  }
</script>

{#snippet rowMenu(item: T)}
  <ActionMenu label="Actions for {getKey(item)}">
    {#snippet children()}
      {@render actions?.({ item })}
    {/snippet}
  </ActionMenu>
{/snippet}

<!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_noninteractive_element_interactions (delegates to a native button) -->
<div class="responsive-table" class:interactive={!!rowButton} role="region" aria-label={label} onclick={rowButton ? activateRow : undefined}>
  {#if cards}
    {@render cardList()}
  {:else}
    {@render dataTable()}
  {/if}
</div>

{#snippet dataTable()}
  <div class="table-wrap" data-variant="table" bind:clientWidth={tableWidth}>
    <table>
      <thead>
        <tr>
          {#each columns as col (col.key)}
            <th class={col.thClass ?? ''}>{col.label}</th>
          {/each}
          {#if actions}<th class="col-actions" aria-label="Actions"></th>{/if}
        </tr>
      </thead>
      <tbody>
        {#each items as item (getKey(item))}
          <tr data-testid={`row-${getKey(item)}`}>
            {#each columns as col (col.key)}
              <td class={col.tdClass ?? ''}>
                {@render cell({ item, column: col })}
              </td>
            {/each}
            {#if actions}
              <td class="actions-cell">
                {#if shouldShowActions(item)}
                  {#if compact}
                    {@render rowMenu(item)}
                  {:else}
                    {@render actions({ item })}
                  {/if}
                {/if}
              </td>
            {/if}
          </tr>
        {/each}
        {#if items.length === 0}
          <tr>
            <td colspan={columns.length + (actions ? 1 : 0)} class="empty-row au-fg-4 au-small">
              {#if empty}{@render empty()}{:else}No items.{/if}
            </td>
          </tr>
        {/if}
      </tbody>
    </table>
  </div>
{/snippet}

{#snippet cardList()}
  <ul class="card-list" data-variant="cards" aria-label={label}>
    {#each items as item (getKey(item))}
      <li class="card" data-testid={`card-${getKey(item)}`}>
        <dl>
          {#each columns as col (col.key)}
            <div class="card-row">
              <dt class="au-nano au-fg-4">{col.label}</dt>
              <dd>{@render cell({ item, column: col })}</dd>
            </div>
          {/each}
        </dl>
        {#if actions && shouldShowActions(item)}
          <div class="card-actions">
            {@render rowMenu(item)}
          </div>
        {/if}
      </li>
    {/each}
    {#if items.length === 0}
      <li class="card empty-card au-fg-4 au-small">
        {#if empty}{@render empty()}{:else}No items.{/if}
      </li>
    {/if}
  </ul>
{/snippet}

<style>
  .responsive-table { width: 100%; }
  .interactive tbody tr:has(:global(button)), .interactive .card:has(:global(button)) { cursor: pointer; }
  .interactive .card:hover { border-color: var(--border-2); }

  .interactive :global(.row-name) {
    font: inherit;
    font-weight: 500;
    color: var(--fg-1);
    cursor: pointer;
    background: none;
    border: none;
    text-align: left;
    overflow-wrap: anywhere;
  }
  .interactive tr:hover :global(.row-name),
  .interactive :global(.row-name:is(:focus-visible, .current)) { color: var(--focus-ring); }
  .interactive tr:has(:global(.row-name.current)) {
    background: var(--accent-subtle);
    box-shadow: inset 2px 0 var(--accent);
  }

  .interactive :global(.row-end) {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--sp-2);
  }
  .interactive :global(.row-end)::after {
    content: '';
    flex-shrink: 0;
    color: var(--fg-4);
    width: 6px;
    height: 6px;
    margin-right: 4px;
    border: solid currentColor;
    border-width: 1px 1px 0 0;
    transform: rotate(45deg);
  }

  .table-wrap {
    container-type: inline-size;
    border: 1px solid var(--border-0);
    border-radius: var(--radius);
  }

  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
  }

  thead th {
    height: 32px;
    padding: 0 var(--sp-3);
    text-align: left;
    background: var(--bg-1);
    color: var(--fg-4);
    font-size: 12px;
    font-weight: 500;
    border-bottom: 1px solid var(--border-0);
    white-space: nowrap;
  }

  tbody tr {
    height: 32px;
    border-bottom: 1px solid var(--border-0);
    transition: background var(--duration-micro) var(--ease-out);
  }
  tbody tr:last-child { border-bottom: none; }
  tbody tr:hover { background: var(--bg-1); }

  td {
    padding: var(--sp-1) var(--sp-3);
    overflow-wrap: anywhere;
  }

  /* Size the last column to its controls. Allow names, hosts and role badges
     to wrap instead of pushing those controls off the edge of the table. */
  .col-actions { width: 1%; }
  .actions-cell {
    padding-block: 0;
    white-space: nowrap;
    text-align: right;
  }
  .responsive-table :global(.copy-id) { white-space: nowrap; }
  .responsive-table :global(.badge) {
    max-width: 100%;
    height: auto;
    min-height: 18px;
    white-space: normal;
    overflow-wrap: anywhere;
  }

  @container (width < 880px) {
    thead th, td { padding-inline: var(--sp-2); }
  }

  .empty-row {
    padding: var(--sp-8) !important;
    text-align: center;
    white-space: normal;
  }

  .card-list {
    display: flex;
    flex-direction: column;
    gap: var(--sp-2);
    list-style: none;
    padding: 0;
  }

  .card {
    position: relative;
    background: var(--bg-1);
    border: 1px solid var(--border-0);
    border-radius: var(--radius);
    padding: var(--sp-3);
  }

  .card dl {
    display: grid;
    grid-template-columns: fit-content(34%) minmax(0, 1fr);
    align-items: baseline;
    gap: var(--sp-1) var(--sp-3);
    overflow-wrap: anywhere;
  }
  .card-row { display: contents; }
  .card-row dd { font-size: 13px; color: var(--fg-2); }
  .card-row:first-child dd { font-size: 14px; font-weight: 500; color: var(--fg-1); }
  .card:has(.card-actions) .card-row:nth-child(-n + 2) dd { padding-right: var(--sp-10); }

  .card-actions {
    position: absolute;
    top: var(--sp-2);
    right: var(--sp-2);
  }

  .empty-card {
    text-align: center;
    padding: var(--sp-6) var(--sp-3);
  }
</style>
