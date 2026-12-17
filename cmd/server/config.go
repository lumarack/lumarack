package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/lumarack/lumarack/internal/bmc/proxy"
	rf "github.com/lumarack/lumarack/internal/core/redfish"
)

type config struct {
	listen       string
	dataDir      string
	logFormat    string
	allowedHosts []string
	// trustedProxies are the reverse proxies whose forwarded client
	// address and scheme are believed.
	trustedProxies []netip.Prefix
	tlsCertFile    string
	tlsKeyFile     string
	vaultKeyFile   string
	// bmcDomain is the parent of the BMC proxy hosts, lower case without a
	// port, and bmcPort its port ("" for the scheme's default); empty
	// when the proxy is off.
	bmcDomain, bmcPort string
	// bmcCertFile and bmcKeyFile are an optional certificate for the BMC
	// proxy hosts, chosen by SNI.
	bmcCertFile, bmcKeyFile string
	// redfishInterval is the Redfish collector's interval; 0 turns it
	// off.
	redfishInterval time.Duration
	// metricsListen is the separate metrics listener (T7.1b); empty when
	// metrics are off. metricsTokenFile holds its bearer token.
	metricsListen, metricsTokenFile string
	// auditFile receives audit events as JSON lines ("-" for stdout);
	// empty when off (T7.1c).
	auditFile string
	// syslog* configure RFC 5424 audit export; syslogAddress is empty
	// when off, syslogTransport is "tls" or "udp".
	syslogAddress, syslogTransport, syslogCAFile, syslogServerName string
	// vm* configure the virtual media listener (T9.9a); vmListen is empty
	// when it is off. vmCertFile and vmKeyFile give it HTTPS; without them
	// vmAllowHTTP must be set.
	vmListen, vmPublicHost, vmCertFile, vmKeyFile string
	vmDirs                                        []string
	vmAllowHTTP                                   bool
	// oidc is the optional OpenID Connect section (T10.3b), file only.
	oidc oidcFile
	// sources names where each non-default setting came from, in
	// settings order; filled by parseConfig and logged at startup.
	sources []settingSource
}

// settingSource records where a setting's value came from.
type settingSource struct {
	key, source, value string
}

// tlsEnabled reports whether the server serves HTTPS.
func (c config) tlsEnabled() bool { return c.tlsCertFile != "" }

// exposable reports whether the server may listen on a non-loopback
// address: it serves TLS itself or sits behind a trusted proxy (T39).
func (c config) exposable() bool { return c.tlsEnabled() || len(c.trustedProxies) > 0 }

// configFileName is the config file looked up in the data directory when
// --config is not given.
const configFileName = "lumarack.yaml"

// defaultDataDir is the data directory when none is configured.
const defaultDataDir = "./data"

// maxConfigBytes bounds the config file.
const maxConfigBytes = 64 << 10

// envPrefix starts every environment variable the server reads.
const envPrefix = "LUMARACK_"

// fileConfig is the YAML config file. Unknown keys are an error.
type fileConfig struct {
	Listen         string   `yaml:"listen"`
	DataDir        string   `yaml:"data_dir"`
	AllowedHosts   []string `yaml:"allowed_hosts"`
	TrustedProxies []string `yaml:"trusted_proxies"`
	LogFormat      string   `yaml:"log_format"`
	TLS            struct {
		CertFile string `yaml:"cert_file"`
		KeyFile  string `yaml:"key_file"`
	} `yaml:"tls"`
	Vault struct {
		KeyFile string `yaml:"key_file"`
	} `yaml:"vault"`
	BMC struct {
		Domain string `yaml:"domain"`
		TLS    struct {
			CertFile string `yaml:"cert_file"`
			KeyFile  string `yaml:"key_file"`
		} `yaml:"tls"`
	} `yaml:"bmc"`
	Redfish struct {
		Interval string `yaml:"interval"`
	} `yaml:"redfish"`
	Metrics struct {
		Listen    string `yaml:"listen"`
		TokenFile string `yaml:"token_file"`
	} `yaml:"metrics"`
	AuditExport struct {
		File   string `yaml:"file"`
		Syslog struct {
			Address    string `yaml:"address"`
			Transport  string `yaml:"transport"`
			CAFile     string `yaml:"ca_file"`
			ServerName string `yaml:"server_name"`
		} `yaml:"syslog"`
	} `yaml:"audit_export"`
	VirtualMedia struct {
		Listen      string   `yaml:"listen"`
		Dirs        []string `yaml:"dirs"`
		PublicHost  string   `yaml:"public_host"`
		TLSCertFile string   `yaml:"tls_cert_file"`
		TLSKeyFile  string   `yaml:"tls_key_file"`
		AllowHTTP   *bool    `yaml:"allow_http"`
	} `yaml:"virtual_media"`
	OIDC oidcFile `yaml:"oidc"`
}

// setting is one config value, settable by flag, environment and file.
type setting struct {
	key   string // file key, such as "tls.cert_file"
	usage string
	def   string
	file  func(*fileConfig) string
	dst   func(*rawConfig) *string
}

// flagName is the setting's flag: "tls.cert_file" becomes "tls-cert-file".
func (s setting) flagName() string {
	return strings.NewReplacer(".", "-", "_", "-").Replace(s.key)
}

// envName is the setting's environment variable: "tls.cert_file" becomes
// "LUMARACK_TLS_CERT_FILE".
func (s setting) envName() string {
	return envPrefix + strings.ToUpper(strings.ReplaceAll(s.key, ".", "_"))
}

// rawConfig holds the list settings as comma-separated strings until they
// are validated.
type rawConfig struct {
	config
	allowedHosts   string
	trustedProxies string
	bmcDomain      string
	redfish        string
	vmDirs         string
	vmAllowHTTP    string
	oidcSection    oidcFile
}

var settings = []setting{
	{key: "listen", usage: "address to listen on", def: "127.0.0.1:8443",
		file: func(f *fileConfig) string { return f.Listen }, dst: func(c *rawConfig) *string { return &c.listen }},
	{key: "data_dir", usage: "directory for the database and other state", def: defaultDataDir,
		file: func(f *fileConfig) string { return f.DataDir }, dst: func(c *rawConfig) *string { return &c.dataDir }},
	{key: "log_format", usage: "log format: text or json", def: "text",
		file: func(f *fileConfig) string { return f.LogFormat }, dst: func(c *rawConfig) *string { return &c.logFormat }},
	{key: "allowed_hosts", usage: "comma-separated host:port names the server answers for " +
		"(default for a loopback --listen: 127.0.0.1:<port>,localhost:<port>)",
		file: func(f *fileConfig) string { return strings.Join(f.AllowedHosts, ",") },
		dst:  func(c *rawConfig) *string { return &c.allowedHosts }},
	{key: "trusted_proxies", usage: "comma-separated IPs or CIDRs of reverse proxies whose " +
		"X-Forwarded-For and X-Forwarded-Proto are believed; allows plain HTTP on a non-loopback listen",
		file: func(f *fileConfig) string { return strings.Join(f.TrustedProxies, ",") },
		dst:  func(c *rawConfig) *string { return &c.trustedProxies }},
	{key: "tls.cert_file", usage: "PEM certificate chain; serves HTTPS when set with --tls-key-file",
		file: func(f *fileConfig) string { return f.TLS.CertFile }, dst: func(c *rawConfig) *string { return &c.tlsCertFile }},
	{key: "tls.key_file", usage: "PEM private key for --tls-cert-file (mode 0600)",
		file: func(f *fileConfig) string { return f.TLS.KeyFile }, dst: func(c *rawConfig) *string { return &c.tlsKeyFile }},
	{key: "vault.key_file", usage: "vault unseal key file for key-mode unseal at startup (mode 0600)",
		file: func(f *fileConfig) string { return f.Vault.KeyFile }, dst: func(c *rawConfig) *string { return &c.vaultKeyFile }},
	{key: "bmc.domain", usage: "parent domain of the BMC proxy hosts, <endpoint-id>.<domain>, optionally with a port; " +
		"the proxy is off without it",
		file: func(f *fileConfig) string { return f.BMC.Domain }, dst: func(c *rawConfig) *string { return &c.bmcDomain }},
	{key: "bmc.tls.cert_file", usage: "PEM certificate for *.<bmc.domain>; without it the TLS certificate must cover those names",
		file: func(f *fileConfig) string { return f.BMC.TLS.CertFile }, dst: func(c *rawConfig) *string { return &c.bmcCertFile }},
	{key: "bmc.tls.key_file", usage: "PEM private key for --bmc-tls-cert-file (mode 0600)",
		file: func(f *fileConfig) string { return f.BMC.TLS.KeyFile }, dst: func(c *rawConfig) *string { return &c.bmcKeyFile }},
	{key: "redfish.interval", usage: "how often the Redfish collector polls each BMC, between 1m and 24h; 0 turns it off",
		def:  rf.DefaultInterval.String(),
		file: func(f *fileConfig) string { return f.Redfish.Interval }, dst: func(c *rawConfig) *string { return &c.redfish }},
	{key: "metrics.listen", usage: "separate plain-HTTP address serving only GET /metrics; off when empty. " +
		"A non-loopback address needs --metrics-token-file",
		file: func(f *fileConfig) string { return f.Metrics.Listen }, dst: func(c *rawConfig) *string { return &c.metricsListen }},
	{key: "metrics.token_file", usage: "file holding the bearer token /metrics requires, 32 characters or more (mode 0600)",
		file: func(f *fileConfig) string { return f.Metrics.TokenFile }, dst: func(c *rawConfig) *string { return &c.metricsTokenFile }},
	{key: "audit_export.file", usage: "file that receives every audit event as a JSON line, or - for stdout; off when empty",
		file: func(f *fileConfig) string { return f.AuditExport.File }, dst: func(c *rawConfig) *string { return &c.auditFile }},
	{key: "audit_export.syslog.address", usage: "host:port of an RFC 5424 syslog receiver for audit events; off when empty",
		file: func(f *fileConfig) string { return f.AuditExport.Syslog.Address },
		dst:  func(c *rawConfig) *string { return &c.syslogAddress }},
	{key: "audit_export.syslog.transport", usage: "syslog transport: tls (RFC 5425) or udp (plaintext, lossy)", def: "tls",
		file: func(f *fileConfig) string { return f.AuditExport.Syslog.Transport },
		dst:  func(c *rawConfig) *string { return &c.syslogTransport }},
	{key: "audit_export.syslog.ca_file", usage: "PEM CA certificates that verify the syslog receiver (default: system roots)",
		file: func(f *fileConfig) string { return f.AuditExport.Syslog.CAFile },
		dst:  func(c *rawConfig) *string { return &c.syslogCAFile }},
	{key: "audit_export.syslog.server_name", usage: "name the syslog receiver's certificate must hold (default: the address's host)",
		file: func(f *fileConfig) string { return f.AuditExport.Syslog.ServerName },
		dst:  func(c *rawConfig) *string { return &c.syslogServerName }},
	{key: "virtual_media.listen", usage: "separate address on the management network serving virtual media images " +
		"to BMCs; off when empty",
		file: func(f *fileConfig) string { return f.VirtualMedia.Listen }, dst: func(c *rawConfig) *string { return &c.vmListen }},
	{key: "virtual_media.dirs", usage: "comma-separated absolute directories holding .iso and .img images " +
		"(not writable by other users)",
		file: func(f *fileConfig) string { return strings.Join(f.VirtualMedia.Dirs, ",") },
		dst:  func(c *rawConfig) *string { return &c.vmDirs }},
	{key: "virtual_media.public_host", usage: "DNS name or IP address BMCs use to reach --virtual-media-listen",
		file: func(f *fileConfig) string { return f.VirtualMedia.PublicHost },
		dst:  func(c *rawConfig) *string { return &c.vmPublicHost }},
	{key: "virtual_media.tls_cert_file", usage: "PEM certificate for the virtual media listener; serves HTTPS",
		file: func(f *fileConfig) string { return f.VirtualMedia.TLSCertFile },
		dst:  func(c *rawConfig) *string { return &c.vmCertFile }},
	{key: "virtual_media.tls_key_file", usage: "PEM private key for --virtual-media-tls-cert-file (mode 0600)",
		file: func(f *fileConfig) string { return f.VirtualMedia.TLSKeyFile },
		dst:  func(c *rawConfig) *string { return &c.vmKeyFile }},
	{key: "virtual_media.allow_http", usage: "serve virtual media over plain HTTP, without a certificate; anyone on the " +
		"management network can then replace the image a BMC boots", def: "false",
		file: func(f *fileConfig) string { return boolString(f.VirtualMedia.AllowHTTP) },
		dst:  func(c *rawConfig) *string { return &c.vmAllowHTTP }},
}

// boolString is a YAML boolean as a setting value: "" when unset.
func boolString(b *bool) string {
	if b == nil {
		return ""
	}
	return strconv.FormatBool(*b)
}

// parseConfig merges, for each setting, the flag, the LUMARACK_ environment
// variable, the config file and the default, in that order of precedence,
// and validates the result. getenv is os.LookupEnv outside tests.
func parseConfig(args []string, getenv func(string) (string, bool), output io.Writer) (config, error) {
	fs := flag.NewFlagSet("lumarack", flag.ContinueOnError)
	fs.SetOutput(output)
	configFlag := fs.String("config", "",
		"YAML config file (default: "+configFileName+" in the data directory, if present; env "+envPrefix+"CONFIG)")
	flagValues := make([]*string, len(settings))
	for i, s := range settings {
		flagValues[i] = fs.String(s.flagName(), s.def, s.usage+" (env "+s.envName()+")")
	}
	if err := fs.Parse(args); err != nil {
		return config{}, err
	}
	if fs.NArg() > 0 {
		return config{}, fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	setFlags := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	env := func(name string) (string, bool) {
		v, ok := getenv(name)
		v = strings.TrimSpace(v)
		return v, ok && v != ""
	}

	// The config file: --config, then LUMARACK_CONFIG, then the default
	// file in the data directory, which may be missing.
	path, explicit := *configFlag, setFlags["config"]
	if !explicit {
		path, explicit = env(envPrefix + "CONFIG")
	}
	if !explicit {
		dataDir := defaultDataDir
		if setFlags["data-dir"] {
			dataDir = fs.Lookup("data-dir").Value.String()
		} else if v, ok := env(envPrefix + "DATA_DIR"); ok {
			dataDir = v
		}
		path = filepath.Join(dataDir, configFileName)
	}
	file, found, err := readConfigFile(path, explicit)
	if err != nil {
		return config{}, err
	}
	if found && !explicit && file.DataDir != "" {
		return config{}, fmt.Errorf("%s: data_dir cannot be set in the config file inside the data directory; "+
			"pass the file with --config to set it", path)
	}

	var raw rawConfig
	for i, s := range settings {
		value, source := s.def, ""
		if setFlags[s.flagName()] {
			value, source = *flagValues[i], "flag"
		} else if v, ok := env(s.envName()); ok {
			value, source = v, "env"
		} else if v := strings.TrimSpace(s.file(&file)); v != "" {
			value, source = v, "file "+path
		}
		*s.dst(&raw) = value
		if source != "" {
			raw.sources = append(raw.sources, settingSource{key: s.key, source: source, value: value})
		}
	}
	raw.oidcSection = file.OIDC
	return raw.validate()
}

// readConfigFile decodes the YAML file at path. A missing file is an error
// only when it was named explicitly.
func readConfigFile(path string, explicit bool) (fileConfig, bool, error) {
	var fc fileConfig
	f, err := os.Open(path) // #nosec G304 -- the operator names the config file
	if errors.Is(err, os.ErrNotExist) && !explicit {
		return fc, false, nil
	}
	if err != nil {
		return fc, false, fmt.Errorf("opening config file: %w", err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return fc, false, fmt.Errorf("reading config file %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return fc, false, fmt.Errorf("config file %s is not a regular file", path)
	}
	// The file decides listen, allowed_hosts and the key paths; another user
	// who can write it could expose the server (Unix; ACLs on Windows).
	if perm := info.Mode().Perm(); runtime.GOOS != "windows" && perm&0o022 != 0 {
		return fc, false, fmt.Errorf("config file %s is writable by other users (mode %04o); restrict it with: chmod go-w %s",
			path, perm, path)
	}
	// Its owner can always chmod it writable again.
	if err := refuseForeignOwner(path, info); err != nil {
		return fc, false, fmt.Errorf("config file: %w", err)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return fc, false, fmt.Errorf("reading config file %s: %w", path, err)
	}
	if len(data) > maxConfigBytes {
		return fc, false, fmt.Errorf("config file %s is larger than %d bytes", path, maxConfigBytes)
	}
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&fc); err != nil && !errors.Is(err, io.EOF) {
		return fc, false, fmt.Errorf("config file %s: %w", path, err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return fc, false, fmt.Errorf("config file %s must hold exactly one YAML document", path)
	}
	return fc, true, nil
}

// validate checks the merged values.
func (raw rawConfig) validate() (config, error) {
	cfg := raw.config
	if cfg.logFormat != "text" && cfg.logFormat != "json" {
		return config{}, fmt.Errorf("invalid log_format %q: want text or json", cfg.logFormat)
	}
	if (cfg.tlsCertFile == "") != (cfg.tlsKeyFile == "") {
		return config{}, errors.New("tls.cert_file and tls.key_file must be set together")
	}
	allowed, err := allowedHosts(cfg.listen, raw.allowedHosts)
	if err != nil {
		return config{}, err
	}
	cfg.allowedHosts = allowed
	if cfg.trustedProxies, err = trustedProxies(raw.trustedProxies); err != nil {
		return config{}, err
	}
	if err := cfg.setBMC(raw.bmcDomain); err != nil {
		return config{}, err
	}
	d, err := time.ParseDuration(raw.redfish)
	if err != nil || !rf.ValidInterval(d) {
		return config{}, fmt.Errorf("invalid redfish.interval %q: want 0 (off) or a duration from 1m to 24h, such as 5m",
			raw.redfish)
	}
	cfg.redfishInterval = d
	if err := cfg.checkOps(); err != nil {
		return config{}, err
	}
	if err := cfg.setVMedia(raw.vmDirs, raw.vmAllowHTTP); err != nil {
		return config{}, err
	}
	if err := raw.oidcSection.check(cfg); err != nil {
		return config{}, err
	}
	cfg.oidc = raw.oidcSection
	return cfg, nil
}

// setBMC validates the BMC proxy settings (T4.2). The domain must not be,
// or contain, one of the app's own host names, so no name is both an app
// origin and a BMC origin. Without TLS or a trusted proxy (a loopback
// listener) it must end in .localhost, which browsers resolve to loopback.
func (c *config) setBMC(value string) error {
	if (c.bmcCertFile == "") != (c.bmcKeyFile == "") {
		return errors.New("bmc.tls.cert_file and bmc.tls.key_file must be set together")
	}
	if value == "" {
		if c.bmcCertFile != "" {
			return errors.New("bmc.tls.cert_file needs bmc.domain")
		}
		return nil
	}
	name, port, err := proxy.ParseDomain(value)
	if err != nil {
		return fmt.Errorf("invalid bmc.domain %q: %w", value, err)
	}
	for _, h := range c.allowedHosts {
		host := h
		if hn, _, err := net.SplitHostPort(h); err == nil {
			host = hn
		}
		host = strings.TrimSuffix(strings.Trim(host, "[]"), ".")
		if host == name || strings.HasSuffix(host, "."+name) {
			return fmt.Errorf("bmc.domain %q must not equal or contain the allowed host %q", value, h)
		}
	}
	if !c.exposable() && !strings.HasSuffix(name, ".localhost") {
		return fmt.Errorf("bmc.domain %q needs TLS or trusted_proxies; on a loopback listener without them, "+
			"use a name ending in .localhost", value)
	}
	if c.bmcCertFile != "" && !c.tlsEnabled() {
		return errors.New("bmc.tls.cert_file needs tls.cert_file: the server serves the BMC hosts' certificate " +
			"only when it serves TLS itself")
	}
	c.bmcDomain, c.bmcPort = name, port
	return nil
}

// trustedProxies parses a comma-separated list of IP addresses and CIDR
// prefixes. A prefix that covers every address is refused: it would let
// any client set its own address and scheme.
func trustedProxies(value string) ([]netip.Prefix, error) {
	var prefixes []netip.Prefix
	for _, e := range strings.Split(value, ",") {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		var p netip.Prefix
		if strings.Contains(e, "/") {
			var err error
			if p, err = netip.ParsePrefix(e); err != nil {
				return nil, fmt.Errorf("invalid trusted_proxies entry %q: want an IP address or CIDR", e)
			}
			if p.Addr().Is4In6() {
				if p.Bits() < 96 {
					return nil, fmt.Errorf("invalid trusted_proxies entry %q: write IPv4 ranges as IPv4", e)
				}
				p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
			}
			p = p.Masked()
		} else {
			a, err := netip.ParseAddr(e)
			if err != nil || a.Zone() != "" {
				return nil, fmt.Errorf("invalid trusted_proxies entry %q: want an IP address or CIDR", e)
			}
			a = a.Unmap()
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if p.Bits() == 0 {
			return nil, fmt.Errorf("invalid trusted_proxies entry %q: it would trust every address", e)
		}
		prefixes = append(prefixes, p)
	}
	return prefixes, nil
}

// allowedHosts returns the Host values the server answers for. An explicit
// list wins; otherwise a loopback listen address gets the loopback names for
// its port, and any other listen address is refused, so a server reachable
// from the network never answers for arbitrary host names.
func allowedHosts(listen, value string) ([]string, error) {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return nil, fmt.Errorf("invalid listen address %q: %w", listen, err)
	}
	if strings.TrimSpace(value) != "" {
		var hosts []string
		for _, h := range strings.Split(value, ",") {
			h = strings.ToLower(strings.TrimSpace(h))
			if h == "" {
				continue
			}
			if !validAllowedHost(h) {
				return nil, fmt.Errorf("invalid allowed_hosts entry %q: want host or host:port, IPv6 in brackets", h)
			}
			hosts = append(hosts, h)
		}
		return hosts, nil
	}

	ip := net.ParseIP(host)
	if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return nil, fmt.Errorf("allowed_hosts (--allowed-hosts) is required when listen is not a loopback address (%s)", listen)
	}
	hosts := []string{net.JoinHostPort("localhost", port)}
	if host != "localhost" {
		hosts = append(hosts, net.JoinHostPort(host, port))
	} else {
		hosts = append(hosts, net.JoinHostPort("127.0.0.1", port))
	}
	return hosts, nil
}

// validAllowedHost reports whether h is a host name or address, optionally
// with a port from 1 to 65535; an IPv6 address must be in brackets.
func validAllowedHost(h string) bool {
	if strings.ContainsAny(h, "/@ ") {
		return false
	}
	bracketed := strings.HasPrefix(h, "[")
	host, port, err := net.SplitHostPort(h)
	switch {
	case err == nil:
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 || strings.HasPrefix(port, "+") {
			return false
		}
	case bracketed:
		if !strings.HasSuffix(h, "]") {
			return false
		}
		host = h[1 : len(h)-1]
	default:
		host = h
	}
	if bracketed {
		return strings.Contains(host, ":") && net.ParseIP(host) != nil
	}
	return host != "" && !strings.ContainsAny(host, "[]:")
}

// wideProxies returns the trusted_proxies entries that cover a very large
// part of the address space (shorter than /8 for IPv4, /32 for IPv6); such
// a list likely trusts clients, not just proxies.
func wideProxies(prefixes []netip.Prefix) []string {
	var wide []string
	for _, p := range prefixes {
		if (p.Addr().Is4() && p.Bits() < 8) || (p.Addr().Is6() && p.Bits() < 32) {
			wide = append(wide, p.String())
		}
	}
	return wide
}
