<!--
  A host page's sections and their content (R0.16). Terminal and Files are the
  window's own tabs, which the workspace shows beside the section list; every
  other section is here. The page stays mounted while it is open.
-->
<script module lang="ts">
  import Archive from '@lucide/svelte/icons/package';
  import Clock from '@lucide/svelte/icons/clock';
  import Cog from '@lucide/svelte/icons/cog';
  import Container from '@lucide/svelte/icons/container';
  import Cpu from '@lucide/svelte/icons/cpu';
  import FolderOpen from '@lucide/svelte/icons/folder-open';
  import LayoutDashboard from '@lucide/svelte/icons/layout-dashboard';
  import ScrollText from '@lucide/svelte/icons/scroll-text';
  import ShieldCheck from '@lucide/svelte/icons/shield-check';
  import SquareTerminal from '@lucide/svelte/icons/square-terminal';
  import type { Section } from './host-pages.svelte';

  export const sections: { id: Section; label: string; icon: typeof Clock; ssh: boolean }[] = [
    { id: 'overview', label: 'Overview', icon: LayoutDashboard, ssh: false },
    { id: 'terminal', label: 'Terminal', icon: SquareTerminal, ssh: true },
    { id: 'files', label: 'Files', icon: FolderOpen, ssh: true },
    { id: 'docker', label: 'Docker', icon: Container, ssh: true },
    { id: 'services', label: 'Services', icon: Cog, ssh: true },
    { id: 'logs', label: 'Logs', icon: ScrollText, ssh: true },
    { id: 'cron', label: 'Cron', icon: Clock, ssh: true },
    { id: 'updates', label: 'Updates', icon: Archive, ssh: true },
    { id: 'security', label: 'Security check', icon: ShieldCheck, ssh: true },
    { id: 'bmc', label: 'BMC', icon: Cpu, ssh: false },
  ];
</script>

<script lang="ts">
  import Button from '../components/Button.svelte';
  import type { ToolsContext } from '../servertools/context';
  import Cron from '../servertools/Cron.svelte';
  import Docker from '../servertools/Docker.svelte';
  import Services from '../servertools/Services.svelte';
  import ToolsBody from '../servertools/ToolsBody.svelte';
  import ToolsGate from '../servertools/ToolsGate.svelte';
  import type { Endpoint, Workspace } from '../workspace/api';
  import Bmc from './Bmc.svelte';
  import Hardware from './Hardware.svelte';
  import { isTabSection, type HostPage } from './host-pages.svelte';
  import Logs from './Logs.svelte';
  import Overview from './Overview.svelte';
  import Security from './Security.svelte';
  import Updates from './Updates.svelte';

  interface Props {
    page: HostPage;
    workspace: Workspace;
    /** The page is on screen. */
    visible: boolean;
    askSudo: () => void;
    onShowHost: () => void;
    onAddEndpoint: () => void;
    onOpenPanel: (e: Endpoint) => void;
    onOpenDirect: (e: Endpoint) => void;
    onRedfishChanged?: () => void;
  }

  let { page, workspace, visible, askSudo, onShowHost, onAddEndpoint, onOpenPanel, onOpenDirect, onRedfishChanged }: Props = $props();

  const section = $derived(page.section);
  const label = $derived(sections.find((s) => s.id === section)?.label ?? '');
  const needsTools = $derived(!isTabSection(section) && section !== 'bmc');
</script>

{#snippet noSsh()}
  <div class="empty">
    <p>This host has no SSH address in Lumarack. Terminal, files and server tools need one.</p>
    <Button onclick={onAddEndpoint}>Add SSH address</Button>
  </div>
{/snippet}

{#snippet content(ctx: ToolsContext)}
  {#if section === 'overview'}
    <Overview {ctx} {page} {visible} />
  {:else if section === 'docker'}
    <h2 class="heading-2">Docker</h2>
    <Docker {ctx} {visible} />
  {:else if section === 'services'}
    <h2 class="heading-2">Services</h2>
    {#key page.failed}<Services {ctx} {visible} failedFirst={page.failed > 0} />{/key}
  {:else if section === 'logs'}
    <Logs {ctx} {page} {visible} />
  {:else if section === 'cron'}
    <h2 class="heading-2">Cron</h2>
    <Cron {ctx} />
  {:else if section === 'updates'}
    <Updates {ctx} {page} {visible} />
  {:else if section === 'security'}
    <Security {ctx} {page} />
  {/if}
{/snippet}

<div class="content" class:hidden={!visible || isTabSection(section)} role="region" aria-label="{label} of {page.hostName}" tabindex="-1" data-host-page={page.id}>
  {#if section === 'bmc'}
    <Bmc {page} {workspace} {visible} {onOpenPanel} {onOpenDirect} onAddBmc={onAddEndpoint} {onShowHost} {onRedfishChanged} />
  {:else if needsTools}
    <ToolsBody>
      {#if !page.endpointId}
        <h2 class="heading-2">{label}</h2>
        {@render noSsh()}
        {#if section === 'overview'}
          <h3 class="label">Hardware</h3>
          <Hardware {page} {visible} />
        {/if}
      {:else}
        <!-- The overview shows the hardware also while the host itself cannot be reached. -->
        {#if section === 'overview' && page.tools.failure}
          <h2 class="heading-2">Overview</h2>
        {:else if !page.tools.overview}
          <h2 class="heading-2">{label}</h2>
        {/if}
        <ToolsGate tools={page.tools} place={page} onScreen={visible} {onShowHost} {askSudo} openLog={(pick) => page.openLog(pick)} children={content} />
        {#if section === 'overview' && page.tools.failure}
          <h3 class="label">Hardware</h3>
          <Hardware {page} {visible} />
        {/if}
      {/if}
    </ToolsBody>
  {/if}
</div>

<style>
  .content {
    display: flex;
    flex-direction: column;
    gap: var(--space-4);
    min-width: 0;
    min-height: 0;
    overflow: auto;
    padding: var(--space-6);
    background: var(--bg-000);
    color: var(--ink-100);
  }

  .content:focus {
    outline: none;
  }

  .content.hidden {
    display: none;
  }

  .content :global(.heading-2) {
    margin: 0;
  }

  .empty {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: var(--space-3);
  }

  .empty p,
  h3 {
    margin: 0;
  }
</style>
