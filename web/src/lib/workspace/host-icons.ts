// The host icons a user can pick (R0.10), in the server's list
// (inventory.Icons). Systems are a two-letter mark drawn here, device kinds
// are Lucide icons: no vendor's logo is used.
export const hostIcons = [
  { id: 'linux', label: 'Linux', mark: 'Lx' },
  { id: 'ubuntu', label: 'Ubuntu', mark: 'Ub' },
  { id: 'debian', label: 'Debian', mark: 'De' },
  { id: 'fedora', label: 'Fedora', mark: 'Fe' },
  { id: 'redhat', label: 'Red Hat', mark: 'RH' },
  { id: 'centos', label: 'CentOS', mark: 'Ce' },
  { id: 'rocky', label: 'Rocky Linux', mark: 'Ro' },
  { id: 'alma', label: 'AlmaLinux', mark: 'Al' },
  { id: 'suse', label: 'SUSE', mark: 'SU' },
  { id: 'arch', label: 'Arch Linux', mark: 'Ar' },
  { id: 'alpine', label: 'Alpine', mark: 'Ap' },
  { id: 'mint', label: 'Linux Mint', mark: 'Mi' },
  { id: 'raspberry', label: 'Raspberry Pi', mark: 'Pi' },
  { id: 'freebsd', label: 'FreeBSD', mark: 'FB' },
  { id: 'openbsd', label: 'OpenBSD', mark: 'OB' },
  { id: 'netbsd', label: 'NetBSD', mark: 'NB' },
  { id: 'windows', label: 'Windows', mark: 'Wi' },
  { id: 'macos', label: 'macOS', mark: 'Ma' },
  { id: 'switch', label: 'Network switch' },
  { id: 'router', label: 'Router' },
  { id: 'firewall', label: 'Firewall' },
  { id: 'storage', label: 'Storage' },
  { id: 'hypervisor', label: 'Hypervisor' },
  { id: 'server', label: 'Server' },
  { id: 'workstation', label: 'Workstation' },
  { id: 'printer', label: 'Printer' },
  { id: 'ups', label: 'UPS' },
  { id: 'database', label: 'Database' },
  { id: 'container', label: 'Container' },
  { id: 'cloud', label: 'Cloud' },
] as const satisfies readonly { id: string; label: string; mark?: string }[];

export type HostIconId = (typeof hostIcons)[number]['id'];

/** The icon for an ID from the server, or null for none or one not in the list. */
export function hostIcon(id: unknown): (typeof hostIcons)[number] | null {
  return hostIcons.find((i) => i.id === id) ?? null;
}
