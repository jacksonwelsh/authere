import { on } from 'svelte/events';
import {
  AUDIT_PAGE_SIZE, auditRead, getApplications, getAuditEventTypes, getInvitations,
  getMe, getMyTotpStatus, getRoles, getSettings, getUsers, listMyAppPasswords,
  listMyPasskeys, listMySshKeys,
} from './api';
import { consoleAnchor, consolePage, plainClick } from './navigation';
import { clearPrefetch, prefetch } from './prefetch';

function prepare(link: HTMLAnchorElement, isAdmin: boolean) {
  if (link.href === location.href || !link.isConnected) return;
  const page = consolePage(link.pathname);
  if (!isAdmin && page !== 'account' && page !== 'credentials') return;

  switch (page) {
    case 'users': return prefetch(getUsers);
    case 'roles': return prefetch(getRoles);
    case 'applications': return prefetch(getApplications, getRoles);
    case 'settings': return prefetch(getSettings, getRoles);
    case 'invitations': return prefetch(getInvitations);
    case 'account': return prefetch(getMe);
    case 'credentials': return prefetch(listMyAppPasswords, getMyTotpStatus, listMyPasskeys, listMySshKeys);
    case 'audit': {
      const user_id = new URLSearchParams(link.search).get('user_id') || undefined;
      prefetch(auditRead({ limit: AUDIT_PAGE_SIZE, offset: 0, user_id }), getAuditEventTypes);
    }
  }
}

// Delegate once for the rail, mobile menu and links inside the page, including
// the filtered audit link in User details. Sweeping across the rail is cheap.
export function prefetchLinks(shell: HTMLElement, isAdmin: () => boolean) {
  let timer: ReturnType<typeof setTimeout>;
  function cancel() {
    clearTimeout(timer);
  }
  function schedule(link: HTMLAnchorElement) {
    cancel();
    timer = setTimeout(() => prepare(link, isAdmin()), 50);
  }
  function reset() {
    cancel();
    clearPrefetch();
  }
  const off = [
    on(shell, 'pointerover', event => {
      if (event.pointerType === 'touch' || event.buttons || event.metaKey || event.ctrlKey ||
          event.shiftKey || event.altKey) return;
      const link = consoleAnchor(event.target);
      if (!link || (event.relatedTarget instanceof Node && link.contains(event.relatedTarget))) return;
      schedule(link);
    }),
    on(shell, 'pointerout', event => {
      const link = consoleAnchor(event.target);
      if (link && !(event.relatedTarget instanceof Node && link.contains(event.relatedTarget))) cancel();
    }),
    on(shell, 'focusin', event => {
      const link = consoleAnchor(event.target);
      if (link?.matches(':focus-visible')) schedule(link);
    }),
    on(shell, 'focusout', cancel),
    on(shell, 'pointerdown', event => {
      cancel();
      if (event.pointerType === 'mouse' || !plainClick(event) || !event.isPrimary) return;
      const link = consoleAnchor(event.target);
      if (link) prepare(link, isAdmin());
    }),
    on(document, 'visibilitychange', reset),
    on(window, 'pagehide', reset),
    on(window, 'blur', reset),
  ];
  return {
    destroy() {
      off.forEach(remove => remove());
      reset();
    },
  };
}
