<!--
  A host's icon (R0.10): the one the user chose, else the one detected from
  the SSH server, else a plain server. It sits beside the environment tag and
  never replaces it.
-->
<script lang="ts">
  import AppWindow from '@lucide/svelte/icons/app-window';
  import BatteryCharging from '@lucide/svelte/icons/battery-charging';
  import BrickWall from '@lucide/svelte/icons/brick-wall';
  import Cloud from '@lucide/svelte/icons/cloud';
  import Container from '@lucide/svelte/icons/container';
  import Database from '@lucide/svelte/icons/database';
  import HardDrive from '@lucide/svelte/icons/hard-drive';
  import Layers from '@lucide/svelte/icons/layers';
  import Monitor from '@lucide/svelte/icons/monitor';
  import Network from '@lucide/svelte/icons/network';
  import Printer from '@lucide/svelte/icons/printer';
  import Router from '@lucide/svelte/icons/router';
  import Server from '@lucide/svelte/icons/server';
  import { hostIcon } from './host-icons';

  interface Props {
    icon?: string;
    detected?: string;
    size?: number;
    /** Said to a screen reader; without it the icon is decoration beside the host's name. */
    named?: boolean;
  }

  let { icon = '', detected = '', size = 16, named = false }: Props = $props();

  const drawn = {
    switch: Network,
    router: Router,
    firewall: BrickWall,
    storage: HardDrive,
    hypervisor: Layers,
    server: Server,
    workstation: Monitor,
    printer: Printer,
    ups: BatteryCharging,
    database: Database,
    container: Container,
    cloud: Cloud,
    windows: AppWindow,
  } as const;

  const found = $derived(hostIcon(icon) ?? hostIcon(detected));
  const Drawn = $derived(found && found.id in drawn ? drawn[found.id as keyof typeof drawn] : null);
  const mark = $derived(!Drawn && found && 'mark' in found ? found.mark : '');
</script>

<span class="host-icon" role={named && found ? 'img' : undefined} aria-label={named && found ? found.label : undefined} aria-hidden={named && found ? undefined : 'true'} title={found?.label}>
  {#if mark}
    <svg width={size} height={size} viewBox="0 0 24 24">
      <rect x="1" y="1" width="22" height="22" rx="6" fill="none" stroke="currentColor" stroke-width="2" />
      <text x="12" y="16" text-anchor="middle" font-size="11" font-weight="600" fill="currentColor">{mark}</text>
    </svg>
  {:else if Drawn}
    <Drawn {size} aria-hidden="true" />
  {:else}
    <Server {size} aria-hidden="true" />
  {/if}
</span>

<style>
  .host-icon {
    display: inline-flex;
    flex: none;
  }

  text {
    font-family: var(--font-sans);
  }
</style>
