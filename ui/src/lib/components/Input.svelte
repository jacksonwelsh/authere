<script lang="ts">
  import type { HTMLInputAttributes } from 'svelte/elements';

  interface Props {
    value?: string;
    type?: string;
    placeholder?: string;
    label?: string;
    error?: string;
    disabled?: boolean;
    autofocus?: boolean;
    autocomplete?: HTMLInputAttributes['autocomplete'];
    id?: string;
    onchange?: (v: string) => void;
    oninput?: (v: string) => void;
    onkeydown?: (e: KeyboardEvent) => void;
    onblur?: () => void;
  }
  let {
    value = $bindable(''),
    type = 'text',
    placeholder = '',
    label = '',
    error = '',
    disabled = false,
    autofocus = false,
    autocomplete,
    id,
    onchange,
    oninput,
    onkeydown,
    onblur,
  }: Props = $props();

  const generatedId = $props.id();
  const inputId = $derived(id ?? generatedId);
</script>

<div class="field" class:has-error={!!error}>
  {#if label}
    <label for={inputId} class="field-label au-nano">{label}</label>
  {/if}
  <input
    {type}
    {placeholder}
    {disabled}
    {autofocus}
    {autocomplete}
    id={inputId}
    aria-invalid={error ? true : undefined}
    aria-describedby={error ? `${inputId}-error` : undefined}
    bind:value
    onchange={() => onchange?.(value)}
    oninput={() => oninput?.(value)}
    {onkeydown}
    {onblur}
    class="au-input"
  />
  {#if error}
    <p class="field-error au-small" id={`${inputId}-error`}>{error}</p>
  {/if}
</div>

<style>
  .field { display: flex; flex-direction: column; gap: var(--sp-1); min-width: 0; }

  .field-label {
    color: var(--fg-3);
    letter-spacing: 0.06em;
  }

  .has-error .au-input { border-color: var(--danger); }
  .field-error { color: var(--danger); margin-top: 2px; }
</style>
