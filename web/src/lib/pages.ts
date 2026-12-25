// Every page's one name and icon: the top bar, the user menu and the page
// header all read them here, so that they never differ.
import Bell from '@lucide/svelte/icons/bell';
import BookOpen from '@lucide/svelte/icons/book-open';
import CirclePlay from '@lucide/svelte/icons/circle-play';
import CalendarClock from '@lucide/svelte/icons/calendar-clock';
import CircleUser from '@lucide/svelte/icons/circle-user';
import ClipboardList from '@lucide/svelte/icons/clipboard-list';
import Gauge from '@lucide/svelte/icons/gauge';
import KeyRound from '@lucide/svelte/icons/key-round';
import PictureInPicture from '@lucide/svelte/icons/picture-in-picture-2';
import Radar from '@lucide/svelte/icons/radar';
import ScrollText from '@lucide/svelte/icons/scroll-text';
import Server from '@lucide/svelte/icons/server';
import Settings from '@lucide/svelte/icons/settings';
import ShieldCheck from '@lucide/svelte/icons/shield-check';
import SlidersHorizontal from '@lucide/svelte/icons/sliders-horizontal';
import SquareTerminal from '@lucide/svelte/icons/square-terminal';
import Users from '@lucide/svelte/icons/users';

export const pages = {
  hosts: { href: '/', label: 'Hosts', icon: Server },
  overview: { href: '/overview', label: 'Host status', icon: Gauge },
  credentials: { href: '/credentials', label: 'Credential profiles', icon: KeyRound },
  discovery: { href: '/discovery', label: 'Discover devices', icon: Radar },
  runs: { href: '/runs', label: 'Run command', icon: SquareTerminal },
  schedules: { href: '/schedules', label: 'Schedules', icon: CalendarClock },
  alerts: { href: '/alerts', label: 'Alerts', icon: Bell },
  recordings: { href: '/recordings', label: 'Recordings', icon: CirclePlay },
  runbooks: { href: '/runbooks', label: 'Runbooks', icon: BookOpen },
  members: { href: '/members', label: 'Members', icon: Users },
  workspaceSettings: { href: '/workspace-settings', label: 'Workspace settings', icon: SlidersHorizontal },
  reports: { href: '/reports', label: 'Reports', icon: ClipboardList },
  audit: { href: '/audit', label: 'Audit log', icon: ScrollText },
  admin: { href: '/admin', label: 'Administration', icon: ShieldCheck },
  account: { href: '/account', label: 'Account', icon: CircleUser },
  settings: { href: '/settings', label: 'Settings', icon: Settings },
  popout: { href: '/popout', label: 'Pop-out window', icon: PictureInPicture },
} as const;
