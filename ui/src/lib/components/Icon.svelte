<script module lang="ts">
  // Filled variants distinguish the current destination in the navigation.
  import appWindowFill from '@phosphor-icons/core/fill/app-window-fill.svg?raw';
  import envelopeSimpleFill from '@phosphor-icons/core/fill/envelope-simple-fill.svg?raw';
  import gearFill from '@phosphor-icons/core/fill/gear-fill.svg?raw';
  import listMagnifyingGlassFill from '@phosphor-icons/core/fill/list-magnifying-glass-fill.svg?raw';
  import lockKeyFill from '@phosphor-icons/core/fill/lock-key-fill.svg?raw';
  import shieldCheckFill from '@phosphor-icons/core/fill/shield-check-fill.svg?raw';
  import userFill from '@phosphor-icons/core/fill/user-fill.svg?raw';
  import usersFill from '@phosphor-icons/core/fill/users-fill.svg?raw';
  import appWindow from '@phosphor-icons/core/regular/app-window.svg?raw';
  import arrowClockwise from '@phosphor-icons/core/regular/arrow-clockwise.svg?raw';
  import caretDown from '@phosphor-icons/core/regular/caret-down.svg?raw';
  import caretLeft from '@phosphor-icons/core/regular/caret-left.svg?raw';
  import caretRight from '@phosphor-icons/core/regular/caret-right.svg?raw';
  import caretUp from '@phosphor-icons/core/regular/caret-up.svg?raw';
  import checkCircle from '@phosphor-icons/core/regular/check-circle.svg?raw';
  import checkSquare from '@phosphor-icons/core/regular/check-square.svg?raw';
  import circleNotch from '@phosphor-icons/core/regular/circle-notch.svg?raw';
  import copy from '@phosphor-icons/core/regular/copy.svg?raw';
  import dotsThreeVertical from '@phosphor-icons/core/regular/dots-three-vertical.svg?raw';
  import downloadSimple from '@phosphor-icons/core/regular/download-simple.svg?raw';
  import envelopeSimple from '@phosphor-icons/core/regular/envelope-simple.svg?raw';
  import funnel from '@phosphor-icons/core/regular/funnel.svg?raw';
  import gear from '@phosphor-icons/core/regular/gear.svg?raw';
  import info from '@phosphor-icons/core/regular/info.svg?raw';
  import key from '@phosphor-icons/core/regular/key.svg?raw';
  import link from '@phosphor-icons/core/regular/link.svg?raw';
  import list from '@phosphor-icons/core/regular/list.svg?raw';
  import listMagnifyingGlass from '@phosphor-icons/core/regular/list-magnifying-glass.svg?raw';
  import lockKey from '@phosphor-icons/core/regular/lock-key.svg?raw';
  import magnifyingGlass from '@phosphor-icons/core/regular/magnifying-glass.svg?raw';
  import pencilSimple from '@phosphor-icons/core/regular/pencil-simple.svg?raw';
  import plus from '@phosphor-icons/core/regular/plus.svg?raw';
  import shieldCheck from '@phosphor-icons/core/regular/shield-check.svg?raw';
  import signOut from '@phosphor-icons/core/regular/sign-out.svg?raw';
  import square from '@phosphor-icons/core/regular/square.svg?raw';
  import user from '@phosphor-icons/core/regular/user.svg?raw';
  import users from '@phosphor-icons/core/regular/users.svg?raw';
  import warning from '@phosphor-icons/core/regular/warning.svg?raw';
  import warningCircle from '@phosphor-icons/core/regular/warning-circle.svg?raw';
  import x from '@phosphor-icons/core/regular/x.svg?raw';
  import xCircle from '@phosphor-icons/core/regular/x-circle.svg?raw';

  const icons = {
    'app-window-fill': appWindowFill,
    'envelope-simple-fill': envelopeSimpleFill,
    'gear-fill': gearFill,
    'list-magnifying-glass-fill': listMagnifyingGlassFill,
    'lock-key-fill': lockKeyFill,
    'shield-check-fill': shieldCheckFill,
    'user-fill': userFill,
    'users-fill': usersFill,
    'app-window': appWindow,
    'arrow-clockwise': arrowClockwise,
    'caret-down': caretDown,
    'caret-left': caretLeft,
    'caret-right': caretRight,
    'caret-up': caretUp,
    'check-circle': checkCircle,
    'check-square': checkSquare,
    'circle-notch': circleNotch,
    copy,
    'dots-three-vertical': dotsThreeVertical,
    'download-simple': downloadSimple,
    'envelope-simple': envelopeSimple,
    funnel,
    gear,
    info,
    key,
    link,
    list,
    'list-magnifying-glass': listMagnifyingGlass,
    'lock-key': lockKey,
    'magnifying-glass': magnifyingGlass,
    'pencil-simple': pencilSimple,
    plus,
    'shield-check': shieldCheck,
    'sign-out': signOut,
    square,
    user,
    users,
    warning,
    'warning-circle': warningCircle,
    x,
    'x-circle': xCircle,
  };
</script>

<script lang="ts">
  let { name, class: className = '' }: { name: keyof typeof icons; class?: string } = $props();
</script>

<span class="au-icon {className}" class:spin={name === 'circle-notch'} aria-hidden="true">
  {@html icons[name]}
</span>

<style>
  .au-icon {
    display: inline-flex;
    width: 1em;
    height: 1em;
    flex-shrink: 0;
    pointer-events: none;
    vertical-align: -0.125em;
  }
  .au-icon :global(svg) { width: 100%; height: 100%; }
  @media (prefers-reduced-motion: no-preference) {
    .spin { animation: spin 0.7s linear infinite; }
  }
  @keyframes spin { to { transform: rotate(360deg); } }
</style>
