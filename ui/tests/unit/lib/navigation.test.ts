import { describe, expect, it } from 'vitest';
import { consoleLink, consolePage } from '../../../src/lib/navigation';

function click(href: string, init?: MouseEventInit, props?: Partial<HTMLAnchorElement>) {
  const link = document.createElement('a');
  Object.assign(link, { href }, props);
  const child = link.appendChild(document.createElement('span'));
  const event = new MouseEvent('click', { bubbles: true, cancelable: true, ...init });
  let destination: URL | undefined;
  link.addEventListener('click', e => {
    destination = consoleLink(e);
    e.preventDefault();
  });
  child.dispatchEvent(event);
  return destination;
}

describe('console navigation', () => {
  it('resolves known routes including the Users alias', () => {
    expect(consolePage('/admin/users')).toBe('users');
    expect(consolePage('/admin/')).toBe('users');
    expect(consolePage('/admin/roles/')).toBe('roles');
    expect(consolePage('/admin/roles/unknown')).toBeUndefined();
  });

  it('navigates through child elements and preserves the audit query', () => {
    expect(click('/admin/audit?user_id=alice')?.search).toBe('?user_id=alice');
  });

  it('leaves downloads, changed targets, fragments and modified clicks to the browser', () => {
    expect(click('/admin', {}, { download: 'file' })).toBeUndefined();
    expect(click('/admin', {}, { target: '_blank' })).toBeUndefined();
    expect(click('/admin#anchor')).toBeUndefined();
    for (const init of [{ ctrlKey: true }, { metaKey: true }, { shiftKey: true }, { altKey: true }, { button: 1 }]) {
      expect(click('/admin', init)).toBeUndefined();
    }
  });

  it('does not intercept links outside the signed-in console', () => {
    for (const path of ['https://other.example/admin', '/api/me', '/login', '/register', '/reset-password']) {
      expect(click(path)).toBeUndefined();
    }
  });
});
