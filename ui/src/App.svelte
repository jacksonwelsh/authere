<script lang="ts">
  import { onMount, tick } from 'svelte';
  import { getMe, type Me, type User } from './lib/api';
  import { consoleLink, consolePage } from './lib/navigation';
  import Button from './lib/components/Button.svelte';
  import Icon from './lib/components/Icon.svelte';
  import Toast from './lib/components/Toast.svelte';
  import { toasts } from './lib/toast.svelte';

  import Login from './routes/Login.svelte';
  import Register from './routes/Register.svelte';
  import ResetPassword from './routes/ResetPassword.svelte';

  let me = $state<Me | null>(null);
  let views = $state.raw<typeof import('./routes/console') | null>(null);
  let current = $state(new URL(window.location.href));
  const page = $derived(consolePage(current.pathname) ?? 'users');
  let profileStatus = $state<'ready' | 'loading' | 'failed'>('ready');

  function signedInLocation(user: Me) {
    const isAdmin = user.roles.includes('admin');
    if (location.pathname === '/' || (!isAdmin && location.pathname.startsWith('/admin'))) {
      history.replaceState(null, '', isAdmin ? '/admin' : '/account');
    }
    return new URL(location.href);
  }

  onMount(async () => {
    if (['/login', '/register', '/reset-password'].includes(location.pathname)) return;
    try {
      // Fetch the console alongside the session. A missing chunk after a deploy
      // needs a page reload, while a failed session still goes to login.
      const [user, pages] = await Promise.all([
        getMe(),
        import('./routes/console').catch(() => null),
      ]);
      // Set the route before mounting the keyed page so it only fetches once.
      current = signedInLocation(user);
      views = pages;
      me = user;
    } catch {
      const redirectUri = encodeURIComponent(location.pathname + location.search);
      location.href = `/login?redirect_uri=${redirectUri}`;
      return;
    }

    if (views && sessionStorage.getItem('authere:registrationSuccess') === '1') {
      sessionStorage.removeItem('authere:registrationSuccess');
      toasts.success('Account created successfully.');
    }
  });

  function onupdated(user: User) {
    if (me && me.user_id === user.id) {
      me = { ...me, username: user.username, name: user.name, email: user.email };
    }
  }

  // Account's data is /me itself. Other pages load their own protected data
  // immediately, without a second round trip to check the session first.
  async function checkSession(loadProfile = false) {
    if (!me) return;
    const target = current;
    if (loadProfile) profileStatus = 'loading';
    try {
      const fresh = await getMe();
      if (fresh.user_id !== me.user_id || fresh.roles.includes('admin') !== me.roles.includes('admin')) {
        // Another tab signed in as someone else, or the user's access changed.
        location.reload();
        return;
      }
      if (loadProfile && current === target) {
        me = fresh;
        profileStatus = 'ready';
      }
    } catch {
      // The API client handles expired sessions. A failed background check
      // shouldn't discard an in-progress edit on a flaky connection.
      if (loadProfile && current === target) profileStatus = 'failed';
    }
  }

  async function showLocation() {
    if (!me) return;
    current = signedInLocation(me);
    if (page === 'account') void checkSession(true);
    // Let any closing dialog or mobile drawer finish restoring focus first.
    await tick();
    const main = document.querySelector('main');
    if (main) {
      main.scrollTop = 0;
      main.focus({ preventScroll: true });
    }
  }

  function onclick(event: MouseEvent) {
    if (!me) return;
    const url = consoleLink(event);
    if (!url) return;
    event.preventDefault();
    if (url.href === location.href) return;
    history.pushState(null, '', url.href);
    void showLocation();
  }
</script>

<svelte:window {onclick} onpopstate={showLocation} />
<svelte:document onvisibilitychange={() => { if (!document.hidden) void checkSession(); }} />

{#if current.pathname === '/login'}
  <Login />
{:else if current.pathname === '/register'}
  <Register />
{:else if current.pathname === '/reset-password'}
  <ResetPassword />
{:else if me && views}
  <views.Shell activePage={page} username={me.username} roles={me.roles}>
    {#key current}
      {#if page === 'users'}
        <views.Users {onupdated} />
      {:else if page === 'roles'}
        <views.Roles />
      {:else if page === 'applications'}
        <views.Applications />
      {:else if page === 'audit'}
        <views.AuditLog />
      {:else if page === 'settings'}
        <views.Settings />
      {:else if page === 'invitations'}
        <views.Invitations />
      {:else if page === 'account'}
        {#if profileStatus === 'loading'}
          <p class="au-loading au-fg-3" role="status"><Icon name="circle-notch" /> Loading profile…</p>
        {:else if profileStatus === 'failed'}
          <div class="au-loading">
            <p role="alert" class="au-small">Could not load profile.</p>
            <Button onclick={() => checkSession(true)}>Try again</Button>
          </div>
        {:else}
          <views.Account {me} {onupdated} />
        {/if}
      {:else if page === 'credentials'}
        <views.Credentials />
      {/if}
    {/key}
  </views.Shell>
{:else if me}
  <div class="au-loading">
    <p role="alert">Could not load the console.</p>
    <Button onclick={() => location.reload()}>Reload</Button>
  </div>
{/if}

<Toast items={toasts.items} onremove={(id) => toasts.remove(id)} />
