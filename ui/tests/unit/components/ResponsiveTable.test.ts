import { describe, it, expect, vi } from 'vitest';
import { render, screen, within } from '@testing-library/svelte';
import userEvent from '@testing-library/user-event';
import { createRawSnippet } from 'svelte';
import ResponsiveTable from '../../../src/lib/components/ResponsiveTable.svelte';

interface Row {
  id: string;
  name: string;
  username: string;
}

const columns = [
  { key: 'name',     label: 'Name' },
  { key: 'username', label: 'Username' },
];

const items: Row[] = [
  { id: 'u1', name: 'Alice Smith', username: 'alice' },
  { id: 'u2', name: 'Bob Jones',   username: 'bob' },
];

// Svelte compiles snippets into generated JS, but createRawSnippet lets us hand-roll
// one for test fixtures. The signature matches <cell({ item, column })>.
const cellSnippet = createRawSnippet<[{ item: Row; column: { key: string; label: string } }]>(
  (getArgs) => ({
    render: () => {
      const { item, column } = getArgs();
      return `<span>${(item as any)[column.key]}</span>`;
    },
  }),
);

const actionsSnippet = createRawSnippet<[{ item: Row }]>((getArgs) => ({
  render: () => {
    const { item } = getArgs();
    return `<button type="button" class="btn" data-testid="edit-${item.id}">Edit</button>`;
  },
}));

const emptySnippet = createRawSnippet(() => ({
  render: () => '<span>No rows here.</span>',
}));

describe('ResponsiveTable', () => {
  it('renders a column header and one row per item in table mode', () => {
    render(ResponsiveTable, {
      props: {
        columns,
        items,
        getKey: (r: Row) => r.id,
        label: 'Users',
        cell: cellSnippet,
      },
    });

    // Column headers.
    expect(screen.getByRole('columnheader', { name: 'Name' })).toBeInTheDocument();
    expect(screen.getByRole('columnheader', { name: 'Username' })).toBeInTheDocument();

    // One row per item.
    expect(screen.getByTestId('row-u1')).toBeInTheDocument();
    expect(screen.getByTestId('row-u2')).toBeInTheDocument();
    expect(within(screen.getByTestId('row-u1')).getByText('Alice Smith')).toBeInTheDocument();
  });

  it('switches between a single set of rows and mobile cards on resize', async () => {
    render(ResponsiveTable, {
      props: {
        columns,
        items,
        getKey: (r: Row) => r.id,
        label: 'Users',
        cell: cellSnippet,
        actions: actionsSnippet,
        hasActions: (r: Row) => r.id !== 'u2',
      },
    });

    expect(screen.queryByTestId('card-u1')).not.toBeInTheDocument();
    const width = vi.spyOn(window, 'innerWidth', 'get').mockReturnValue(639);
    try {
      window.dispatchEvent(new Event('resize'));
      const card = await screen.findByTestId('card-u1');
      expect(screen.queryByRole('table')).not.toBeInTheDocument();
      expect(within(card).getByText('Name')).toBeInTheDocument();
      expect(screen.getByText('Alice Smith')).toBeInTheDocument();
      expect(within(card).getByTestId('action-menu-trigger')).toBeInTheDocument();
      expect(within(screen.getByTestId('card-u2')).queryByRole('button')).not.toBeInTheDocument();
      width.mockReturnValue(640);
      window.dispatchEvent(new Event('resize'));
      expect(await screen.findByTestId('row-u1')).toBeInTheDocument();
      expect(screen.queryByTestId('card-u1')).not.toBeInTheDocument();
    } finally {
      width.mockRestore();
    }
  });

  it('renders the empty snippet when items is empty', () => {
    render(ResponsiveTable, {
      props: {
        columns,
        items: [] as Row[],
        getKey: (r: Row) => r.id,
        cell: cellSnippet,
        empty: emptySnippet,
      },
    });
    expect(screen.getByText('No rows here.')).toBeInTheDocument();
  });

  it('renders per-row actions when the actions snippet is provided', () => {
    render(ResponsiveTable, {
      props: {
        columns,
        items,
        getKey: (r: Row) => r.id,
        cell: cellSnippet,
        actions: actionsSnippet,
      },
    });
    // Desktop table shows the action inline for every row.
    expect(screen.getByTestId('edit-u1')).toBeInTheDocument();
    expect(screen.getByTestId('edit-u2')).toBeInTheDocument();
    expect(screen.queryByTestId('action-menu-trigger')).not.toBeInTheDocument();
  });

  it('keeps actions reachable via a menu in a narrow table', async () => {
    const width = vi.spyOn(HTMLElement.prototype, 'clientWidth', 'get').mockReturnValue(760);
    try {
      render(ResponsiveTable, {
        props: {
          columns,
          items,
          getKey: (r: Row) => r.id,
          cell: cellSnippet,
          actions: actionsSnippet,
          hasActions: (r: Row) => r.id === 'u1',
        },
      });
      const row = within(screen.getByTestId('row-u1'));
      expect(row.queryByTestId('edit-u1')).not.toBeInTheDocument();
      expect(within(screen.getByTestId('row-u2')).queryByRole('button')).not.toBeInTheDocument();
      await userEvent.click(row.getByRole('button', { name: 'Actions for u1' }));
      expect(row.getByTestId('edit-u1')).toBeInTheDocument();
    } finally {
      width.mockRestore();
    }
  });

  it('suppresses the actions slot for rows where hasActions returns false', () => {
    render(ResponsiveTable, {
      props: {
        columns,
        items,
        getKey: (r: Row) => r.id,
        cell: cellSnippet,
        actions: actionsSnippet,
        hasActions: (r: Row) => r.id !== 'u2',
      },
    });
    // u1's inline table action renders; u2's does not.
    expect(screen.getByTestId('edit-u1')).toBeInTheDocument();
    expect(screen.queryByTestId('edit-u2')).not.toBeInTheDocument();
  });
});
