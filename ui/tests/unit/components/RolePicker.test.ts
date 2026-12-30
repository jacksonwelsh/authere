import { describe, expect, it, vi } from 'vitest';
import { render, screen, within } from '@testing-library/svelte';
import userEvent from '@testing-library/user-event';
import { fromStore, writable } from 'svelte/store';
import RolePicker from '../../../src/lib/components/RolePicker.svelte';

const roles = [
  { id: 'ops-id', name: 'operators', description: 'Manage shared services' },
  { id: 'guest-id', name: 'guests', description: 'View shared files' },
  { id: 'media-id', name: 'media', description: null },
];

function renderPicker(selected: string[] = [], disabled = false) {
  render(RolePicker, { props: { roles, selected, disabled } });
  return screen.getByRole('combobox', { name: 'Find a role' });
}

describe('RolePicker', () => {
  it('filters by name or description and adds a matching role without losing focus', async () => {
    const input = renderPicker(['guest-id']);
    await userEvent.type(input, 'sHaReD');
    expect(screen.getAllByRole('option')).toHaveLength(1);
    await userEvent.click(screen.getByRole('option', { name: 'operators' }));
    expect(input).toHaveFocus();
    expect(input).toHaveValue('');
    expect(input).toHaveAttribute('aria-expanded', 'false');
    const selected = within(screen.getByRole('list', { name: 'Selected roles' }));
    expect(selected.getByText('Manage shared services')).toBeVisible();
    await userEvent.type(input, 'MED');
    expect(screen.getByRole('option', { name: 'media' })).toBeVisible();
    await userEvent.keyboard('{Enter}');
    expect(selected.getByRole('button', { name: 'Remove media' })).toBeEnabled();
    await userEvent.click(input);
    expect(screen.getByRole('status')).toHaveTextContent('All roles selected.');
  });

  it('navigates by keyboard and handles Escape and Enter before a surrounding drawer or form', async ({ onTestFinished }) => {
    const escape = vi.fn();
    const submit = vi.fn(event => event.preventDefault());
    const form = document.createElement('form');
    document.body.append(form);
    onTestFinished(() => form.remove());
    render(RolePicker, { props: { roles, selected: [] } }, { baseElement: form });
    const input = screen.getByRole('combobox');
    form.onsubmit = submit;
    form.onkeydown = event => { if (event.key === 'Escape' && !event.defaultPrevented) escape(); };
    await userEvent.click(input);
    await userEvent.keyboard('{ArrowUp}');
    expect(input).toHaveAttribute('aria-activedescendant', screen.getByRole('option', { name: 'media' }).id);
    await userEvent.keyboard('{ArrowDown}{ArrowDown}{Enter}');
    expect(screen.getByRole('button', { name: 'Remove guests' })).toBeVisible();
    await userEvent.type(input, 'nonexistent');
    expect(screen.getByRole('status')).toHaveTextContent('No matching roles.');
    await userEvent.keyboard('{Enter}{Escape}');
    expect(screen.getAllByRole('listitem')).toHaveLength(1);
    expect(screen.queryByRole('listbox')).not.toBeInTheDocument();
    expect(input).toHaveFocus();
    expect(escape).not.toHaveBeenCalled();
    expect(submit).not.toHaveBeenCalled();
    await userEvent.keyboard('{Escape}');
    expect(escape).toHaveBeenCalledOnce();
  });

  it('prioritizes IDs over legacy names and keeps unknown values until explicitly removed', async () => {
    const collision = { id: 'other-id', name: 'ops-id', description: null };
    const selection = fromStore(writable(['ops-id', 'guests', 'missing']));
    render(RolePicker, { props: {
      roles: [collision, ...roles],
      get selected() { return selection.current; },
      set selected(next) { selection.current = next; },
    } });
    const input = screen.getByRole('combobox');
    await userEvent.click(input);
    expect(screen.getByRole('option', { name: 'ops-id' })).toBeVisible();
    expect(screen.queryByRole('option', { name: 'operators' })).not.toBeInTheDocument();
    expect(screen.queryByRole('option', { name: 'guests' })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole('option', { name: 'media' }));
    expect(selection.current).toEqual(['ops-id', 'guests', 'missing', 'media-id']);
    await userEvent.click(screen.getByRole('button', { name: 'Remove operators' }));
    expect(screen.getByRole('option', { name: 'operators' })).toBeVisible();
    expect(screen.getByRole('button', { name: 'Remove guests' })).toBeVisible();
    expect(screen.getByRole('button', { name: 'Remove media' })).toBeVisible();
    await userEvent.click(screen.getByRole('button', { name: 'Remove missing' }));
    expect(selection.current).toEqual(['guests', 'media-id']);
    expect(screen.queryByText('missing')).not.toBeInTheDocument();
  });

  it('only accepts an unambiguous or exact typed match without arrow selection', async () => {
    const editors = { id: 'editor-id', name: 'media-editors', description: null };
    render(RolePicker, { props: { roles: [editors, ...roles], selected: [] } });
    await userEvent.type(screen.getByRole('combobox'), 'MED{Enter}');
    expect(screen.queryByRole('listitem')).not.toBeInTheDocument();
    await userEvent.keyboard('ia{Enter}');
    expect(screen.getByRole('button', { name: 'Remove media' })).toBeVisible();
  });

  it('disables adding and removing while saving', async () => {
    const input = renderPicker(['operators'], true);
    expect(input).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Remove operators' })).toBeDisabled();
    await userEvent.click(input);
    expect(screen.queryByRole('listbox')).not.toBeInTheDocument();
  });
});
