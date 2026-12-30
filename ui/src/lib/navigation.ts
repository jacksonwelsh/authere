export const adminNav = [
  { id: 'users',        label: 'Users',        icon: 'users',                    href: '/admin' },
  { id: 'roles',        label: 'Roles',        icon: 'shield-check',             href: '/admin/roles' },
  { id: 'applications', label: 'Applications', icon: 'app-window',               href: '/admin/applications' },
  { id: 'invitations',  label: 'Invitations',  icon: 'envelope-simple',          href: '/admin/invitations' },
  { id: 'audit',        label: 'Audit log',    icon: 'list-magnifying-glass',    href: '/admin/audit' },
  { id: 'settings',     label: 'Settings',     icon: 'gear',                     href: '/admin/settings' },
] as const;

export const userNav = [
  { id: 'account',     label: 'Account',     icon: 'user',        href: '/account' },
  { id: 'credentials', label: 'Credentials', icon: 'lock-key',    href: '/credentials' },
] as const;

const routes = [...adminNav, ...userNav];
export type ConsolePage = typeof routes[number]['id'];

export function consolePage(path: string): ConsolePage | undefined {
  const clean = path.replace(/\/+$/, '');
  if (clean === '/admin/users') return 'users';
  return routes.find(route => route.href === clean)?.id;
}

// Only plain, same-tab links to known console routes opt in. Auth flows, downloads,
// external links, fragment jumps and browser shortcuts keep native behavior.
export function consoleAnchor(target: EventTarget | null): HTMLAnchorElement | undefined {
  const link = target instanceof Element ? target.closest('a[href]') : null;
  if (!(link instanceof HTMLAnchorElement) || link.hasAttribute('download') ||
      (link.target && link.target !== '_self')) return;
  if (link.origin === location.origin && !link.hash && consolePage(link.pathname)) return link;
}

export function plainClick(event: MouseEvent): boolean {
  return !event.defaultPrevented && event.button === 0 &&
    !event.ctrlKey && !event.metaKey && !event.shiftKey && !event.altKey;
}

export function consoleLink(event: MouseEvent): URL | undefined {
  if (!plainClick(event)) return;
  const link = consoleAnchor(event.target);
  if (link) return new URL(link.href);
}
