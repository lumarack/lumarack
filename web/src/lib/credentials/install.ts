/** The shell command that appends a public key to a user's authorized_keys. */
export function installCommand(line: string): string {
  // Inside single quotes only a single quote needs care; a key's comment may hold one.
  const quoted = `'${line.replaceAll("'", "'\\''")}'`;
  return `umask 077 && mkdir -p ~/.ssh && printf '%s\\n' ${quoted} >> ~/.ssh/authorized_keys`;
}
