package sshx

// toolSecurity reads what the security check of one host judges (R0.17, T210).
// It changes nothing. What only root may read comes from one shell, so that
// sudo is asked once; its first line is the user it ran as, so that an empty
// answer is not taken for a good one.
const toolSecurity = toolOpen +
	`k id "$(sed -n "s/^ID=//p" /etc/os-release 2>/dev/null | tr -d "\"")"; k version "$(sed -n "s/^VERSION_ID=//p" /etc/os-release 2>/dev/null | tr -d "\"")"; ` +
	`k name "$(sed -n "s/^PRETTY_NAME=//p" /etc/os-release 2>/dev/null | tr -d "\"")"; ` + toolRestart +
	`k aslr "$(cat /proc/sys/kernel/randomize_va_space 2>/dev/null)"; k sync "$(timedatectl show -p NTPSynchronized --value 2>/dev/null </dev/null)"; ` +
	`k ufw "$(sed -n "s/^ENABLED=//p" /etc/ufw/ufw.conf 2>/dev/null)"; k firewalld "$(systemctl is-active firewalld 2>/dev/null </dev/null)"; ` +
	`p=; [ -S /var/run/docker.sock ] && p=$(stat -L -c "%a %U %G" /var/run/docker.sock 2>/dev/null); k socket "$p"; ` +
	`k dockergroup "$(getent group docker 2>/dev/null | cut -d: -f4)"; k sshd "$(command -v sshd || ls /usr/sbin/sshd 2>/dev/null)"; ` +
	`k autoapt "$(apt-config dump APT::Periodic::Unattended-Upgrade 2>/dev/null </dev/null)"; ` +
	`k autodnf "$(systemctl is-enabled dnf-automatic.timer dnf-automatic-install.timer dnf5-automatic.timer 2>/dev/null </dev/null | grep -x enabled)"; ` +
	`echo "@@LRT:ports@@"; if command -v ss >/dev/null; then echo known; ss -Hltn 2>/dev/null </dev/null | head -n 500; fi; ` +
	`echo "@@LRT:uid0@@"; cut -d: -f1,3 /etc/passwd 2>/dev/null | grep -E ":0*0$" | head -n 50; ` +
	`echo "@@LRT:writable@@"; find /etc /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin /usr/lib/systemd -xdev "(" -type f -o -type d ")" -perm -0002 -not -perm -1000 -print 2>/dev/null </dev/null | head -n 30; ` +
	`echo "@@LRT:root@@"; R /bin/sh -c "id -u; echo @@LRT:sshconf@@; \$(command -v sshd || echo /usr/sbin/sshd) -T 2>/dev/null | ` +
	`grep -iE \"^(permitrootlogin|passwordauthentication|kbdinteractiveauthentication|permitemptypasswords) \"; ` +
	`echo @@LRT:empty@@; if [ -r /etc/shadow ]; then echo known; grep -E \"^[^:]+::\" /etc/shadow | cut -d: -f1 | head -n 50; fi; ` +
	`echo @@LRT:nopasswd@@; if [ -r /etc/sudoers ]; then echo known; grep -rhsE \"^[^#]*NOPASSWD\" /etc/sudoers /etc/sudoers.d | cut -c 1-200 | head -n 30; fi; ` +
	`echo @@LRT:filter@@; nft list ruleset 2>/dev/null | grep -cE \"hook input\"; nft list ruleset 2>/dev/null | grep -cE \"policy (drop|reject)|[[:space:]](drop|reject)([[:space:]]|\$)\"; ` +
	`iptables -S INPUT 2>/dev/null | grep -cv \"^-P INPUT ACCEPT\"; echo done" 2>/dev/null; end 0` + toolClose
