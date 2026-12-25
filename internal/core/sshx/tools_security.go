package sshx

// sudoersRules prints what the rules of sudo say about its question for a
// password. A line that ends in a backslash goes on in the next, which read
// joins. A # starts a comment unless a number follows: #1000 is a user.
const sudoersRules = `for f in /etc/sudoers /etc/sudoers.d/*; do cat "$f"; echo; done 2>/dev/null | ` +
	`while IFS= read l; do printf "%s\n" "$l"; done | ` +
	`grep -E "^([^#]|#[0-9])*NOPASSWD|^[[:space:]]*Defaults([^#]|#[0-9])*authenticate" | cut -c 1-2000 | head -n 30`

// sudoersQuoted is the same for the inside of double quotes; a constant, as every
// script is.
const sudoersQuoted = `for f in /etc/sudoers /etc/sudoers.d/*; do cat \"\$f\"; echo; done 2>/dev/null | ` +
	`while IFS= read l; do printf \"%s\\n\" \"\$l\"; done | ` +
	`grep -E \"^([^#]|#[0-9])*NOPASSWD|^[[:space:]]*Defaults([^#]|#[0-9])*authenticate\" | cut -c 1-2000 | head -n 30`

// toolSecurity reads what the security check of one host judges (R0.17, T210).
// It changes nothing. What only root may read comes from one shell, so that
// sudo is asked once; its first line is the user it ran as, so that an empty
// answer is not taken for a good one.
const toolSecurity = toolOpen +
	`k id "$(sed -n "s/^ID=//p" /etc/os-release 2>/dev/null | tr -d "\"")"; k version "$(sed -n "s/^VERSION_ID=//p" /etc/os-release 2>/dev/null | tr -d "\"")"; ` +
	`k name "$(sed -n "s/^PRETTY_NAME=//p" /etc/os-release 2>/dev/null | tr -d "\"")"; ` + toolRestart +
	`k aslr "$(cat /proc/sys/kernel/randomize_va_space 2>/dev/null)"; k sync "$(timedatectl show -p NTPSynchronized --value 2>/dev/null </dev/null)"; ` +
	`k ufw "$(sed -n "s/^ENABLED=//p" /etc/ufw/ufw.conf 2>/dev/null)"; k ufwinput "$(sed -n "s/^DEFAULT_INPUT_POLICY=//p" /etc/default/ufw 2>/dev/null | tr -d "\"")"; k firewalld "$(systemctl is-active firewalld 2>/dev/null </dev/null)"; ` +
	`p=; [ -S /var/run/docker.sock ] && { p=$(stat -L -c "%a %U %G" /var/run/docker.sock 2>/dev/null) || p=unknown; }; k socket "$p"; ` +
	`k dockergroup "$(getent group "${p##* }" 2>/dev/null | cut -d: -f4)"; k sshd "$(command -v sshd || ls /usr/sbin/sshd 2>/dev/null)"; ` +
	`k autoapt "$(apt-config dump APT::Periodic::Unattended-Upgrade 2>/dev/null </dev/null)"; ` +
	// The timer of dnf-automatic only downloads unless it is told to install.
	`a=$(systemctl is-enabled dnf-automatic-install.timer 2>/dev/null </dev/null); [ "$a" = enabled ] || { a=; ` +
	`systemctl is-enabled dnf-automatic.timer dnf5-automatic.timer 2>/dev/null </dev/null | grep -q -x enabled && ` +
	`grep -qisE "^[[:space:]]*apply_updates[[:space:]]*=[[:space:]]*(yes|true|on|1)" /etc/dnf/automatic.conf /etc/dnf/dnf5-plugins/automatic.conf </dev/null && a=enabled; }; k autodnf "$a"; ` +
	`echo "@@LRT:ports@@"; if o=$(ss -Hltn 2>/dev/null </dev/null) && [ "$(printf "%s\n" "$o" | wc -l)" -le 500 ]; then echo known; printf "%s\n" "$o"; fi; ` +
	`echo "@@LRT:uid0@@"; cut -d: -f1,3 /etc/passwd 2>/dev/null | grep -E ":0*0$" | head -n 50; ` +
	`echo "@@LRT:writable@@"; find /etc -maxdepth 0 -xdev -perm -0002 -not -perm -1000 -print >/dev/null 2>&1 </dev/null && echo known; find /etc /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin /usr/lib/systemd -xdev "(" -type f -o -type d ")" -perm -0002 -not -perm -1000 -print 2>/dev/null </dev/null | head -n 30; ` +
	`echo "@@LRT:root@@"; R /bin/sh -c "id -u; echo @@LRT:sshconf@@; \$(command -v sshd || echo /usr/sbin/sshd) -T 2>/dev/null | ` +
	`grep -iE \"^(permitrootlogin|passwordauthentication|kbdinteractiveauthentication|permitemptypasswords) \"; ` +
	// A Match block can say otherwise for some; which, sshd does not list.
	`grep -rqhisE \"^[[:space:]]*match[[:space:]]\" /etc/ssh/sshd_config /etc/ssh/sshd_config.d /usr/etc/ssh/sshd_config /usr/etc/ssh/sshd_config.d && echo match yes; ` +
	`echo @@LRT:empty@@; if [ -r /etc/shadow ]; then echo known; grep -E \"^[^:]+::\" /etc/shadow | cut -d: -f1 | head -n 50; fi; ` +
	`echo @@LRT:nopasswd@@; if [ -r /etc/sudoers ]; then echo known; ` +
	sudoersQuoted + `; fi; ` +
	`echo @@LRT:nft@@; command -v nft >/dev/null && echo known && nft list ruleset 2>/dev/null | head -c 400000; ` +
	`echo; echo @@LRT:iptables@@; command -v iptables >/dev/null && echo known && iptables -S INPUT 2>/dev/null | head -c 100000; echo; echo done" 2>/dev/null; end 0` + toolClose
