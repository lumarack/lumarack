package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// Invented hosts, all inside this program. The server that demo build makes
// brings every SSH connection here and says in a first line which address it
// wanted. The hosts run nothing: they know Lumarack's scripts by a word in each
// and answer from made-up figures.

type world struct {
	password string
	mu       sync.Mutex
	hosts    map[string]*fakeHost
}

type fakeHost struct {
	name, addr string
	n          int
	config     *ssh.ServerConfig
	files      sftp.Handlers

	mu      sync.Mutex
	crontab string
	before  string
	units   map[string]string // name to state
	updated time.Time
}

func serveHosts(ctx context.Context, listen, password string) error {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return errors.New("the invented hosts listen on a loopback address only")
	}
	if password == "" {
		return errors.New("give -password: what the hosts take as login and for sudo")
	}
	w := &world{password: password, hosts: map[string]*fakeHost{}}
	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", listen)
	if err != nil {
		return err
	}
	fmt.Println("invented hosts at", l.Addr())
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go func() {
			// Byte by byte: what follows the line belongs to SSH.
			var line []byte
			for b := make([]byte, 1); len(line) < 64; line = append(line, b[0]) {
				if _, err := c.Read(b); err != nil || b[0] == '\n' {
					break
				}
			}
			if net.ParseIP(string(line)) == nil {
				_ = c.Close()
				return
			}
			w.serve(c, w.host(string(line)))
		}()
	}
}

func (w *world) host(addr string) *fakeHost {
	w.mu.Lock()
	defer w.mu.Unlock()
	if h := w.hosts[addr]; h != nil {
		return h
	}
	name, n := "host", 0
	if ip := net.ParseIP(addr).To4(); ip != nil {
		n = int(ip[3])
	}
	for _, e := range example {
		if e.ssh == n && n > 0 {
			name = e.name
		}
	}
	h := &fakeHost{name: name, addr: addr, n: n, files: sftp.InMemHandler(), crontab: demoCrontab, updated: time.Now().Add(-3 * time.Hour),
		units: map[string]string{"backup.service": "failed"}}
	if n%5 != 0 {
		h.units["backup.service"] = "inactive"
	}
	// A key that is the same after every start: it protects nothing.
	seed := sha256.Sum256([]byte("lumarack demo host " + addr))
	signer, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed[:]))
	if err != nil {
		panic(err)
	}
	h.config = &ssh.ServerConfig{ServerVersion: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.14", PasswordCallback: func(_ ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		if subtle.ConstantTimeCompare(p, []byte(w.password)) != 1 {
			return nil, errors.New("wrong password")
		}
		return nil, nil
	}}
	h.config.AddHostKey(signer)
	h.fill()
	w.hosts[addr] = h
	return h
}

func (w *world) serve(c net.Conn, h *fakeHost) {
	defer func() { _ = c.Close() }()
	conn, channels, requests, err := ssh.NewServerConn(c, h.config)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(requests)
	for nc := range channels {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "not here")
			continue
		}
		if ch, reqs, err := nc.Accept(); err == nil {
			go h.session(conn.User(), ch, reqs, w.password)
		}
	}
}

// channel is the server's end of a session.
type channel interface {
	io.ReadWriteCloser
	SendRequest(name string, wantReply bool, payload []byte) (bool, error)
}

func (h *fakeHost) session(user string, ch channel, reqs <-chan *ssh.Request, password string) {
	for r := range reqs {
		switch r.Type {
		case "pty-req", "window-change", "env":
			reply(r, r.Type != "env")
		case "subsystem":
			reply(r, true)
			go func() {
				s := sftp.NewRequestServer(ch, h.files, sftp.WithStartDirectory("/home/"+user))
				_ = s.Serve()
				_ = ch.Close()
			}()
		case "shell":
			reply(r, true)
			go func() { h.shell(user, ch); exit(ch, 0) }()
		case "exec":
			var cmd struct{ Command string }
			_ = ssh.Unmarshal(r.Payload, &cmd)
			reply(r, true)
			go func() {
				if !strings.Contains(cmd.Command, "@@LR") {
					if strings.Contains(cmd.Command, "exec ") { // a shell with Lumarack's prompt
						h.shell(user, ch)
					} else {
						_, _ = io.WriteString(ch, h.answer(user, cmd.Command))
					}
				} else {
					_, _ = io.WriteString(ch, h.script(user, cmd.Command, bufio.NewReader(ch), password))
				}
				exit(ch, 0)
			}()
		default:
			reply(r, false)
		}
	}
}

func reply(r *ssh.Request, ok bool) {
	if r.WantReply {
		_ = r.Reply(ok, nil)
	}
}

func exit(ch channel, code uint32) {
	_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{code}))
	_ = ch.Close()
}

// shell echoes and knows a handful of commands.
func (h *fakeHost) shell(user string, ch channel) {
	prompt := "\x1b[1;32m" + user + "@" + h.name + "\x1b[0m:\x1b[1;34m~\x1b[0m$ "
	_, _ = io.WriteString(ch, "Welcome to Ubuntu 24.04.3 LTS (GNU/Linux 6.8.0-90-generic x86_64)\r\n\r\n"+prompt)
	var line []byte
	in := bufio.NewReader(ch)
	for {
		b, err := in.ReadByte()
		if err != nil {
			return
		}
		switch {
		case b == '\r' || b == '\n':
			cmd := strings.TrimSpace(string(line))
			line = line[:0]
			_, _ = io.WriteString(ch, "\r\n")
			if cmd == "exit" {
				return
			}
			_, _ = io.WriteString(ch, strings.ReplaceAll(h.answer(user, cmd), "\n", "\r\n")+prompt)
		case b == 4:
			return
		case b == 3:
			line = line[:0]
			_, _ = io.WriteString(ch, "^C\r\n"+prompt)
		case b == 127:
			if len(line) > 0 {
				line = line[:len(line)-1]
				_, _ = io.WriteString(ch, "\b \b")
			}
		case b >= 32:
			line = append(line, b)
			_, _ = ch.Write([]byte{b})
		}
	}
}

func (h *fakeHost) answer(user, cmd string) string {
	word, _, _ := strings.Cut(cmd, " ")
	switch word {
	case "":
		return ""
	case "uptime":
		return " " + time.Now().Format("15:04:05") + " up 41 days,  3:12,  2 users,  load average: 0.42, 0.38, 0.31\n"
	case "hostname":
		return h.name + "\n"
	case "whoami":
		return user + "\n"
	case "ls":
		return "\x1b[1;34mbackup\x1b[0m  \x1b[1;34mreleases\x1b[0m  deploy.sh  notes.txt\n"
	case "df":
		return "Filesystem      Size  Used Avail Use% Mounted on\n" + fmt.Sprintf("/dev/sda2       118G   %dG   %dG  %d%% /\n", h.disk(), 118-h.disk(), h.disk()*100/118) +
			"/dev/sdb1       932G  412G  520G  45% /srv\n"
	case "systemctl":
		return "\x1b[1;32m●\x1b[0m nginx.service - A high performance web server\n     Loaded: loaded (/usr/lib/systemd/system/nginx.service; \x1b[1;32menabled\x1b[0m)\n" +
			"     Active: \x1b[1;32mactive (running)\x1b[0m since Mon 2026-11-16 04:12:09 CET; 5 weeks ago\n   Main PID: 912 (nginx)\n      Tasks: 9\n     Memory: 24.1M\n"
	case "tail":
		return h.log()
	}
	return word + ": command not found\n"
}

func (h *fakeHost) log() string {
	var b strings.Builder
	now := time.Now().Add(-10 * time.Minute)
	for i := range 12 {
		fmt.Fprintf(&b, "%s 198.51.100.%d \"GET /%s HTTP/1.1\" %d %d\n", now.Add(time.Duration(i)*47*time.Second).Format("15:04:05"), 20+i*7,
			[]string{"", "products", "login", "health"}[i%4], []int{200, 200, 304, 200, 404}[i%5], 512+i*731)
	}
	return b.String()
}

func (h *fakeHost) disk() int { return 38 + h.n*7%55 }

// sinceNight is how long ago the invented hosts' 02:30 was.
func sinceNight() time.Duration {
	now := time.Now()
	if berlin, err := time.LoadLocation("Europe/Berlin"); err == nil {
		now = now.In(berlin)
	}
	at := time.Date(now.Year(), now.Month(), now.Day(), 2, 30, 1, 0, now.Location())
	if at.After(now) {
		at = at.AddDate(0, 0, -1)
	}
	return now.Sub(at)
}

const demoCrontab = "# Name: Nightly database dump\n30 2 * * * /usr/local/bin/backup-db --target /srv/backup\n" +
	"# Name: Renew certificates\n15 4 * * 1 /usr/bin/certbot renew --quiet\n" +
	"# Name: Clean old sessions\n*/30 * * * * find /var/tmp/sessions -mmin +120 -delete\n"

func (h *fakeHost) fill() {
	for _, f := range []struct{ dir, name, text string }{
		{"/home/deploy", "deploy.sh", "#!/bin/sh\nset -e\nsystemctl reload nginx\n"},
		{"/home/deploy", "notes.txt", "Example data, nothing real.\n"},
		{"/home/deploy/releases", "2026-12-18.tar.gz", strings.Repeat("x", 48211)},
	} {
		at := ""
		for _, d := range strings.Split(strings.Trim(f.dir, "/"), "/") {
			at += "/" + d
			r := sftp.NewRequest("Mkdir", at)
			_ = h.files.FileCmd.Filecmd(r)
		}
		r := sftp.NewRequest("Put", f.dir+"/"+f.name)
		r.Flags = 0x02 | 0x08 | 0x10 // write, create, truncate
		if w, err := h.files.FilePut.Filewrite(r); err == nil {
			_, _ = w.WriteAt([]byte(f.text), 0)
			if c, ok := w.(io.Closer); ok {
				_ = c.Close()
			}
		}
	}
}

func framed(s string) string { return fmt.Sprintf("%d\n%s\n", len(s), s) }

func sum(s string) string {
	x := sha256.Sum256([]byte(s))
	return hex.EncodeToString(x[:])
}

var demoUnits = [][3]string{
	{"cron.service", "running", "Regular background program processing daemon"}, {"docker.service", "running", "Docker Application Container Engine"},
	{"fail2ban.service", "running", "Fail2Ban Service"}, {"nginx.service", "running", "A high performance web server and a reverse proxy server"},
	{"postgresql@16-main.service", "running", "PostgreSQL Cluster 16-main"}, {"ssh.service", "running", "OpenBSD Secure Shell server"},
	{"systemd-journald.service", "running", "Journal Service"}, {"unattended-upgrades.service", "running", "Unattended Upgrades Shutdown"},
	{"node-exporter.service", "running", "Prometheus exporter for machine metrics"}, {"backup.service", "", "Nightly backup"},
}

const demoPlan = "Inst openssl [3.0.13-0ubuntu3.5] (3.0.13-0ubuntu3.6 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])\n" +
	"Inst libssl3t64 [3.0.13-0ubuntu3.5] (3.0.13-0ubuntu3.6 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])\n" +
	"Inst curl [8.5.0-2ubuntu10.5] (8.5.0-2ubuntu10.6 Ubuntu:24.04/noble-updates [amd64])\n" +
	"Inst nginx [1.24.0-2ubuntu7.4] (1.24.0-2ubuntu7.5 Ubuntu:24.04/noble-updates [amd64])\n" +
	"Inst tzdata [2026a-0ubuntu0.24.04] (2026b-0ubuntu0.24.04 Ubuntu:24.04/noble-updates [all])"

func (h *fakeHost) state(name, usual string) (active, sub string) {
	s := h.units[name]
	if s == "" {
		s = usual
	}
	switch s {
	case "running":
		return "active", "running"
	case "failed":
		return "failed", "failed"
	}
	return "inactive", "dead"
}

func (h *fakeHost) failed() string {
	if a, _ := h.state("backup.service", ""); a == "failed" {
		return "● backup.service loaded failed failed Nightly backup\n"
	}
	return ""
}

// figures of the machine that move a little with time.
func (h *fakeHost) figures() (cpu, mem string, disks string) {
	t := float64(time.Now().UnixMilli())/10 + float64(h.n)*1000
	busy := t*0.2 + 40*math.Sin(t/900)
	cpu = fmt.Sprintf("cpu %d 0 0 %d 0 0 0 0 0 0", int64(busy*4), int64((t-busy)*4))
	used := 16000000 * (30 + h.n*11%50) / 100
	mem = fmt.Sprintf("MemTotal: 16000000 kB\nMemFree: 900000 kB\nMemAvailable: %d kB\nBuffers: 200000 kB\nCached: 3000000 kB\nSwapTotal: 2000000 kB\nSwapFree: 1960000 kB\n", 16000000-used)
	d := h.disk()
	disks = fmt.Sprintf("Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda2 118000000 %d %d %d%% /\n/dev/sdb1 932000000 412000000 520000000 45%% /srv\n", d*1000000, (118-d)*1000000, d*100/118)
	return cpu, mem, disks
}

func (h *fakeHost) procs(more int) string {
	var b strings.Builder
	for i, p := range []struct {
		name       string
		ticks, rss int
	}{{"systemd", 0, 3000}, {"postgres", 9, 260000}, {"nginx", 3, 12000}, {"node-exporter", 1, 6000}, {"dockerd", 2, 24000}, {"sshd", 0, 2400}, {"fail2ban-server", 1, 9000}} {
		fmt.Fprintf(&b, "%d (%s) S 1 1 1 0 -1 0 0 0 0 0 %d 0 0 0 20 0 1 0 77 1000 %d 1\n", 1+i*311, p.name, 100+p.ticks*more, p.rss)
	}
	return b.String()
}

func (h *fakeHost) journal(unit, q string) string {
	var b strings.Builder
	now := time.Now()
	for i := range 60 {
		m := []struct{ who, unit, msg, prio string }{
			{"nginx", "nginx.service", "198.51.100.24 - GET /products 200", "6"}, {"sshd", "ssh.service", "Accepted publickey for deploy from 203.0.113.7 port 51022", "6"},
			{"CRON", "cron.service", "(deploy) CMD (find /var/tmp/sessions -mmin +120 -delete)", "6"}, {"postgres", "postgresql@16-main.service", "checkpoint complete: wrote 412 buffers", "6"},
			{"backup-db", "backup.service", "target /srv/backup is not mounted", "3"}, {"kernel", "", "EXT4-fs (sdb1): mounted filesystem with ordered data mode", "5"},
		}[i%6]
		if unit != "" && m.unit != unit || q != "" && !strings.Contains(strings.ToLower(m.msg), strings.ToLower(q)) {
			continue
		}
		line, _ := json.Marshal(map[string]string{"__CURSOR": fmt.Sprintf("s=demo;i=%x", now.Unix()/60-int64(i)), "__REALTIME_TIMESTAMP": fmt.Sprint(now.Add(-time.Duration(i) * 97 * time.Second).UnixMicro()),
			"PRIORITY": m.prio, "SYSLOG_IDENTIFIER": m.who, "_SYSTEMD_UNIT": m.unit, "MESSAGE": m.msg})
		b.Write(line)
		b.WriteByte('\n')
	}
	return b.String()
}

// script answers one of Lumarack's scripts, told apart by a word of each.
func (h *fakeHost) script(user, cmd string, in *bufio.Reader, password string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	cpu, mem, disks := h.figures()
	if strings.Contains(cmd, "@@LRS:") {
		return "@@LRS:uname@@\nLinux\n@@LRS:uptime@@\n3553920.11 9000000.0\n@@LRS:loadavg@@\n0.42 0.38 0.31 2/412 9911\n@@LRS:stat@@\n" + cpu + "\n@@LRS:meminfo@@\n" + mem +
			"@@LRS:netdev@@\nInter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n" +
			fmt.Sprintf("  eth0: %d 100 0 0 0 0 0 0 %d 100 0 0 0 0 0 0\n", time.Now().UnixMilli()*90, time.Now().UnixMilli()*21) + "@@LRS:df@@\n" + strings.Join(strings.SplitAfter(disks, "\n")[:2], "") + "@@LRS:end@@\n"
	}
	has := func(s string) bool { return strings.Contains(cmd, s) }
	end := func(out string, code int) string {
		return "\n@@LRT:begin@@\n" + out + fmt.Sprintf("\n@@LRT:end:%d@@\n", code)
	}
	if !has("IFS= read -r m") { // the background checks read nothing
		if has("s_client") {
			return end(fmt.Sprintf("packages=apt-get\nlisted=%d\nnow=%d\ncron=yes\ncert=notAfter=%s\n@@LRT:security@@\nknown\n%s\n\n@@LRT:cron@@\n%d\n", h.updated.Unix(), time.Now().Unix(),
				time.Now().Add(time.Duration(5+h.n*9%80)*24*time.Hour).UTC().Format("Jan _2 15:04:05 2006 GMT"), h.plan(), (h.n+1)%7/6), 0)
		}
		return end(fmt.Sprintf("os=Linux\nboot=demo-%s\nrestart=no\nrestartfor=\ncpu=%s\n@@LRT:mem@@\n%s@@LRT:disks@@\n%s\n@@LRT:failed@@\n%s@@LRT:known@@\n", h.addr, cpu, mem, disks, h.failed()), 0)
	}
	read := func() string {
		s, _ := in.ReadString('\n')
		return strings.TrimSuffix(s, "\n")
	}
	root := user == "root"
	if m := read(); m == "ask" {
		if read() != password {
			return end("", 51)
		}
		root = true
	}
	restart := "restart=no\nrestartfor=\n"
	switch {
	case has("k osname"):
		return end(fmt.Sprintf("os=Linux\nuid=1001\nuser=%s\nroot=none\nsudo=yes\nosname=Ubuntu 24.04.3 LTS\nkernel=6.8.0-90-generic\npackages=apt-get\nnow=%d +0100 CET\nzone=/usr/share/zoneinfo/Europe/Berlin\nzonefile=Europe/Berlin\n"+
			"docker=direct\ndockerversion=Docker version 28.4.0, build d8eb465\npodman=no\nrootless=no\nsystemd=yes\nsystemdversion=systemd 255 (255.4-1ubuntu8.10)\njournal=group\ncrontab=yes\ncron=/usr/sbin/cron\ncrontz=no\n", user, time.Now().Unix()), 0)
	case has("@@LRT:cpu1@@"):
		time.Sleep(300 * time.Millisecond)
		later, _, _ := h.figures()
		owners := "/proc/1 root\n/proc/312 postgres\n/proc/623 www-data\n/proc/934 prometheus\n/proc/1245 root\n/proc/1556 root\n/proc/1867 root\n"
		return end("cpus=8\nuptime=3553920.11 9000000.0\nload=0.42 0.38 0.31 2/412 9911\npage=4096\n"+restart+"@@LRT:mem@@\n"+mem+"@@LRT:disks@@\n"+disks+"@@LRT:cpu1@@\n"+cpu+"\n"+h.procs(0)+
			"\n@@LRT:owners@@\n"+owners+"\n@@LRT:cpu2@@\n"+later+"\n"+h.procs(1)+"\n@@LRT:failed@@\n"+h.failed()+"@@LRT:known@@\n", 0)
	case has("ps -a --no-trunc"):
		row := func(n int, name, image, status, ports string) string {
			return fmt.Sprintf("[%q,%q,%q,%q,%q,%q,%q]\n", sum(fmt.Sprint(h.addr, n)), name, image, status, ports, "2026-11-16 04:12:20 +0100 CET", "shop")
		}
		return end(row(1, "shop-web-1", "shop/web:2.8.1", "Up 5 weeks (healthy)", "0.0.0.0:8080->8080/tcp")+row(2, "shop-worker-1", "shop/worker:2.8.1", "Up 5 weeks", "")+
			row(3, "redis-1", "redis:7.4", "Up 5 weeks", "127.0.0.1:6379->6379/tcp")+row(4, "migrate-1", "shop/web:2.8.1", "Exited (0) 5 weeks ago", ""), 0)
	case has("--tail 20000"):
		var b strings.Builder
		for i := range 30 {
			fmt.Fprintf(&b, "%s request %d served in %d ms\n", time.Now().Add(time.Duration(i-30)*13*time.Second).UTC().Format(time.RFC3339Nano), 9100+i, 8+i*5%40)
		}
		return end(b.String(), 0)
	case has("$D restart -t"):
		return end("", 0)
	case has("list-units --type=service --all"):
		var a, b strings.Builder
		for _, u := range demoUnits {
			active, sub := h.state(u[0], u[1])
			fmt.Fprintf(&a, "%s loaded %s %s %s\n", u[0], active, sub, u[2])
			fmt.Fprintf(&b, "%s enabled enabled\n", u[0])
		}
		return end(a.String()+"@@LRT:files@@\n"+b.String(), 0)
	case has("start|stop|restart|enable|disable"):
		unit, action := read(), read()
		if !root {
			return end("", 1)
		}
		switch action {
		case "start", "restart":
			h.units[unit] = "running"
		case "stop":
			h.units[unit] = "inactive"
		}
		return end("", 0)
	case has("-p UnitFileState"):
		unit := read()
		for _, u := range demoUnits {
			if u[0] == unit {
				active, sub := h.state(u[0], u[1])
				return end(fmt.Sprintf("Id=%s\nNames=%s\nDescription=%s\nLoadState=loaded\nActiveState=%s\nSubState=%s\nUnitFileState=enabled\nMainPID=912\nNRestarts=0\nResult=success\nExecMainStatus=0\nMemoryCurrent=25269248\nTasksCurrent=9\nFragmentPath=/usr/lib/systemd/system/%s\n", unit, unit, u[2], active, sub, unit), 0)
			}
		}
		return end("Id="+unit+"\nLoadState=not-found\nActiveState=inactive\nSubState=dead\n", 0)
	case has("--after-cursor"):
		var v [8]string
		for i := range v {
			v[i] = read()
		}
		if v[6] != "" {
			return end("", 0)
		}
		return end(h.journal(v[1], v[7]), 0)
	case has("read -r w"):
		was, want := read(), read()
		text, _ := io.ReadAll(io.LimitReader(in, 256<<10))
		if sum(string(text)) != want {
			return end("", 45)
		}
		if sum(h.crontab) != was {
			return end("", 46)
		}
		h.before, h.crontab = h.crontab, string(text)
		return end("", 0)
	case has("now() { c="):
		kept := "no\n"
		if h.before != "" {
			kept = "yes\n"
		}
		return end("0\n"+framed("")+framed(h.crontab)+kept+framed(h.before), 0)
	case has("/etc/cron.d/*"):
		return end(framed("/etc/crontab")+"yes\n"+framed("17 * * * * root cd / && run-parts --report /etc/cron.hourly\n")+"@@LRT:dirs@@\n"+framed("/etc/cron.daily/logrotate"), 0)
	case has("@@LRT:runs@@"):
		line := func(ago time.Duration, msg string) string {
			b, _ := json.Marshal(map[string]string{"__CURSOR": "s=demo", "__REALTIME_TIMESTAMP": fmt.Sprint(time.Now().Add(-ago).UnixMicro()), "_PID": "4711", "MESSAGE": msg})
			return string(b) + "\n"
		}
		return end(line(20*24*time.Hour, "boot")+"@@LRT:runs@@\n"+line(12*time.Minute, "(deploy) CMD (find /var/tmp/sessions -mmin +120 -delete)")+
			line(sinceNight(), "(deploy) CMD (/usr/local/bin/backup-db --target /srv/backup)"), 0)
	case has("history@@"):
		plan := h.plan()
		return end(framed(plan)+"known=yes\n"+restart+fmt.Sprintf("listed=%d\nbroken=\nunits=yes\n@@LRT:unit@@\nLoadState=not-found\nActiveState=inactive\nDescription=lumarack-update.service\n@@LRT:history@@\n", h.updated.Unix()), 0)
	case has("grep -E \"^(Inst|Remv|Purg) \"") && !has("atwork"):
		return end(framed(demoPlan), 0)
	case has("Error-Mode=any"), has("force-confold"):
		if !root {
			return end("", 1)
		}
		h.updated = time.Now()
		return end("", 0)
	case has("-path /var/log/journal"):
		now := time.Now().Unix()
		return end(fmt.Sprintf("0\nr48211 %d.5 /var/log/syslog\x00r20180 %d.1 /var/log/auth.log\x00r9120 %d.0 /var/log/nginx/access.log\x00r1180 %d.0 /var/log/nginx/error.log\x00-88012 %d.0 /var/log/postgresql/postgresql-16-main.log\x00",
			now-40, now-300, now-9, now-86000, now-120), 0)
	case has("/proc/self/fd/3"):
		text := h.log()
		return end(fmt.Sprintf("77 %d 0\n%s", len(text), text), 0)
	case has("randomize_va_space"):
		id := "1001"
		conf := ""
		if root {
			id, conf = "0", "permitrootlogin no\npasswordauthentication yes\nkbdinteractiveauthentication no\npermitemptypasswords no\n@@LRT:empty@@\nknown\n@@LRT:nopasswd@@\nknown\n@@LRT:nft@@\nknown\n\n@@LRT:iptables@@\nknown\n-P INPUT DROP\n\ndone\n"
		} else {
			conf = "@@LRT:empty@@\n@@LRT:nopasswd@@\n@@LRT:nft@@\nknown\n\n@@LRT:iptables@@\nknown\n\ndone\n"
		}
		return end("id=ubuntu\nversion=24.04\nname=Ubuntu 24.04.3 LTS\n"+restart+"aslr=2\nsync=yes\nufw=yes\nfirewalld=inactive\nsocket=660 root docker\ndockergroup=deploy\nsshd=/usr/sbin/sshd\n"+
			"autoapt=APT::Periodic::Unattended-Upgrade \"1\";\nautodnf=\n@@LRT:ports@@\nknown\nLISTEN 0 128 0.0.0.0:22 0.0.0.0:*\nLISTEN 0 511 0.0.0.0:443 0.0.0.0:*\nLISTEN 0 5 127.0.0.1:5432 0.0.0.0:*\n"+
			"@@LRT:uid0@@\nroot:0\n@@LRT:writable@@\nknown\n@@LRT:root@@\n"+id+"\n@@LRT:sshconf@@\n"+conf, 0)
	case has("systemctl --no-ask-password reboot"), has("systemctl --no-ask-password poweroff"):
		return end("", 1) // nothing here restarts
	}
	return end("", 0)
}

// plan is what apt would install; every third host is up to date.
func (h *fakeHost) plan() string {
	if h.n%3 == 1 {
		return ""
	}
	return demoPlan
}
