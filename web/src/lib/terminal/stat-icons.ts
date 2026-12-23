// The Lucide icon of each statistic, shared by the bar and its detail view.
import Activity from '@lucide/svelte/icons/activity';
import Clock from '@lucide/svelte/icons/clock';
import Cpu from '@lucide/svelte/icons/cpu';
import HardDrive from '@lucide/svelte/icons/hard-drive';
import MemoryStick from '@lucide/svelte/icons/memory-stick';
import Network from '@lucide/svelte/icons/network';
import Replace from '@lucide/svelte/icons/replace';
import Server from '@lucide/svelte/icons/server';
import type { StatKey } from './stats';

export const statIcons: Record<StatKey, typeof Cpu> = {
  cpu: Cpu,
  memory: MemoryStick,
  swap: Replace,
  disk: HardDrive,
  load: Activity,
  uptime: Clock,
  network: Network,
  hardware: Server,
};
