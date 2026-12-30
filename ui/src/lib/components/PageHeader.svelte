<script lang="ts">
  import type { Snippet } from 'svelte';

  let { title, description, children }: {
    title: string;
    description?: string;
    children?: Snippet;
  } = $props();
</script>

<svelte:head><title>{title} · Authere</title></svelte:head>

<header>
  <div>
    <h1 class="au-h3">{title}</h1>
    {#if description}<p class="au-small au-fg-3">{description}</p>{/if}
  </div>
  {@render children?.()}
</header>

<style>
  header {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    justify-content: space-between;
    gap: var(--sp-3);
    margin-bottom: var(--sp-5);
  }
  header > div { display: flex; flex-wrap: wrap; align-items: baseline; gap: var(--sp-2); }
  @media (max-width: 639.98px) {
    header { margin-bottom: var(--sp-4); }
  }
</style>
