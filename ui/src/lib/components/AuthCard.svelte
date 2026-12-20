<script lang="ts">
  import type { Snippet } from 'svelte';
  let { title, description, children }: {
    title: string;
    description: string;
    children: Snippet;
  } = $props();
</script>

<div class="auth-bg au-dotgrid">
  <div class="auth-shell">
    <header class="auth-header">
      <div class="auth-logo">
        <svg width="28" height="28" viewBox="0 0 28 28" fill="none" xmlns="http://www.w3.org/2000/svg">
          <rect width="28" height="28" rx="4" fill="#3B82F6" fill-opacity="0.15"/>
          <path d="M14 5L21 9.5v9L14 23l-7-4.5v-9L14 5z" stroke="#3B82F6" stroke-width="1.5" stroke-linejoin="round" fill="none"/>
          <circle cx="14" cy="14" r="2.5" fill="#3B82F6"/>
        </svg>
        <span class="au-h4">authere</span>
      </div>
      <h1 class="au-h3">{title}</h1>
      <p class="au-small au-fg-3">{description}</p>
    </header>

    {@render children()}
  </div>
</div>

<style>
  .auth-bg {
    min-height: 100%;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: var(--sp-8);
    background-color: var(--bg-0);
  }

  .auth-shell {
    width: 100%;
    max-width: 400px;
    background: var(--bg-1);
    border: 1px solid var(--border-1);
    border-radius: var(--radius);
    padding: var(--sp-8);
    display: flex;
    flex-direction: column;
    gap: var(--sp-6);
  }

  @media (max-width: 639.98px) {
    .auth-bg { padding: var(--sp-4); }
    .auth-shell { padding: var(--sp-6) var(--sp-4); }
  }

  .auth-header { display: flex; flex-direction: column; gap: var(--sp-2); }

  .auth-logo {
    display: flex;
    align-items: center;
    gap: var(--sp-2);
    color: var(--fg-1);
    margin-bottom: var(--sp-2);
  }
</style>
