package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"go.yaml.in/yaml/v3"
)

type config struct {
	listen       string
	dataDir      string
	logFormat    string
	allowedHosts []string
	tlsCertFile  string
	tlsKeyFile   string
	vaultKeyFile string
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
	Listen       string   `yaml:"listen"`
	DataDir      string   `yaml:"data_dir"`
	AllowedHosts []string `yaml:"allowed_hosts"`
	LogFormat    string   `yaml:"log_format"`
	TLS          struct {
		CertFile string `yaml:"cert_file"`
		KeyFile  string `yaml:"key_file"`
	} `yaml:"tls"`
	Vault struct {
		KeyFile string `yaml:"key_file"`
	} `yaml:"vault"`
}

// setting is one config value, settable by flag, environment and file.
type setting struct {
	key   string // file key, such as "tls.cert_file"
	usage string
	def   string
	file  func(*fileConfig) string
	dst   func(*config) *string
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

// rawConfig holds allowed_hosts as a comma-separated string until it is
// validated.
type rawConfig struct {
	config
	allowedHosts string
}

var settings = []setting{
	{key: "listen", usage: "address to listen on", def: "127.0.0.1:8443",
		file: func(f *fileConfig) string { return f.Listen }, dst: func(c *config) *string { return &c.listen }},
	{key: "data_dir", usage: "directory for the database and other state", def: defaultDataDir,
		file: func(f *fileConfig) string { return f.DataDir }, dst: func(c *config) *string { return &c.dataDir }},
	{key: "log_format", usage: "log format: text or json", def: "text",
		file: func(f *fileConfig) string { return f.LogFormat }, dst: func(c *config) *string { return &c.logFormat }},
	{key: "allowed_hosts", usage: "comma-separated host:port names the server answers for " +
		"(default for a loopback --listen: 127.0.0.1:<port>,localhost:<port>)",
		file: func(f *fileConfig) string { return strings.Join(f.AllowedHosts, ",") }},
	{key: "tls.cert_file", usage: "PEM certificate chain; serves HTTPS when set with --tls-key-file",
		file: func(f *fileConfig) string { return f.TLS.CertFile }, dst: func(c *config) *string { return &c.tlsCertFile }},
	{key: "tls.key_file", usage: "PEM private key for --tls-cert-file (mode 0600)",
		file: func(f *fileConfig) string { return f.TLS.KeyFile }, dst: func(c *config) *string { return &c.tlsKeyFile }},
	{key: "vault.key_file", usage: "vault unseal key file for key-mode unseal at startup (mode 0600)",
		file: func(f *fileConfig) string { return f.Vault.KeyFile }, dst: func(c *config) *string { return &c.vaultKeyFile }},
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
		if s.dst == nil {
			raw.allowedHosts = value
		} else {
			*s.dst(&raw.config) = value
		}
		if source != "" {
			raw.sources = append(raw.sources, settingSource{key: s.key, source: source, value: value})
		}
	}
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
	return cfg, nil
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
			if strings.ContainsAny(h, "/@ ") {
				return nil, fmt.Errorf("invalid allowed_hosts entry %q: want host or host:port", h)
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
