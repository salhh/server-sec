package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/hardner/hardner/internal/audit"
	"golang.org/x/crypto/ssh"
)

// SSHConfig describes how to dial a remote target. Either KeyPath or Password
// must be provided; KeyPath is preferred.
type SSHConfig struct {
	Host           string
	Port           int
	User           string
	KeyPath        string
	Password       string
	KnownHostsFile string // optional; if empty, a TOFU-style accept policy is used
	Timeout        time.Duration
}

// ParseTarget parses a target string like "ssh://user@host:port" into an
// SSHConfig. user/port are optional; defaults are current user and 22.
func ParseTarget(target string) (SSHConfig, error) {
	u, err := url.Parse(target)
	if err != nil {
		return SSHConfig{}, fmt.Errorf("parse target: %w", err)
	}
	if u.Scheme != "ssh" {
		return SSHConfig{}, fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
	cfg := SSHConfig{Host: u.Hostname(), Port: 22}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil {
			return SSHConfig{}, fmt.Errorf("invalid port %q", p)
		}
		cfg.Port = n
	}
	if u.User != nil {
		cfg.User = u.User.Username()
	}
	if cfg.User == "" {
		cfg.User = os.Getenv("USER")
	}
	if cfg.Host == "" {
		return SSHConfig{}, errors.New("ssh target requires a host")
	}
	return cfg, nil
}

// SSH is a Runner that executes commands on a remote host via SSH.
type SSH struct {
	cfg    SSHConfig
	client *ssh.Client
	log    *audit.Logger
	target string
}

// NewSSH dials the configured host and returns a connected runner.
func NewSSH(cfg SSHConfig, log *audit.Logger) (*SSH, error) {
	if cfg.Timeout == 0 {
		cfg.Timeout = 15 * time.Second
	}
	if cfg.User == "" {
		return nil, errors.New("ssh: user is required")
	}

	auths, err := buildAuthMethods(cfg)
	if err != nil {
		return nil, err
	}
	hostKeyCallback, err := buildHostKeyCallback(cfg.KnownHostsFile)
	if err != nil {
		return nil, err
	}

	clientCfg := &ssh.ClientConfig{
		User:            cfg.User,
		Auth:            auths,
		HostKeyCallback: hostKeyCallback,
		Timeout:         cfg.Timeout,
	}
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	target := fmt.Sprintf("ssh://%s@%s", cfg.User, addr)
	client, err := ssh.Dial("tcp", addr, clientCfg)
	if log != nil {
		log.Connect(err)
	}
	if err != nil {
		return nil, fmt.Errorf("ssh dial %s: %w", addr, err)
	}
	return &SSH{cfg: cfg, client: client, log: log, target: target}, nil
}

// Target implements Runner.
func (s *SSH) Target() string { return s.target }

// Close implements Runner.
func (s *SSH) Close() error {
	if s.client != nil {
		return s.client.Close()
	}
	return nil
}

// Run implements Runner.
func (s *SSH) Run(ctx context.Context, cmd string) (Result, error) {
	return withAudit(s.log, cmd, func() (Result, error) {
		sess, err := s.client.NewSession()
		if err != nil {
			return Result{}, fmt.Errorf("ssh new session: %w", err)
		}
		defer sess.Close()
		var stdout, stderr bytes.Buffer
		sess.Stdout = &stdout
		sess.Stderr = &stderr

		done := make(chan error, 1)
		go func() { done <- sess.Run(cmd) }()
		select {
		case <-ctx.Done():
			_ = sess.Signal(ssh.SIGKILL)
			return Result{Stdout: stdout.String(), Stderr: stderr.String()}, ctx.Err()
		case err := <-done:
			res := Result{Stdout: stdout.String(), Stderr: stderr.String()}
			if exitErr, ok := err.(*ssh.ExitError); ok {
				res.ExitCode = exitErr.ExitStatus()
				return res, nil
			}
			if err != nil {
				return res, err
			}
			return res, nil
		}
	})
}

// ReadFile implements Runner. We exec `cat -- <path>` rather than open SFTP to
// keep the dependency surface small and to ensure every read is naturally
// audited via the exec path.
func (s *SSH) ReadFile(ctx context.Context, path string) ([]byte, error) {
	res, err := s.Run(ctx, fmt.Sprintf("cat -- %s", shellQuote(path)))
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		if strings.Contains(res.Stderr, "No such file") {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("read %s: %s", path, strings.TrimSpace(res.Stderr))
	}
	return []byte(res.Stdout), nil
}

// Stat implements Runner via `stat -c`.
func (s *SSH) Stat(ctx context.Context, path string) (FileInfo, error) {
	res, err := s.Run(ctx, fmt.Sprintf("stat -c '%%n|%%s|%%f|%%Y|%%u|%%g|%%F' -- %s", shellQuote(path)))
	if err != nil {
		return FileInfo{}, err
	}
	if res.ExitCode != 0 {
		if strings.Contains(res.Stderr, "No such file") {
			return FileInfo{}, ErrNotFound
		}
		return FileInfo{}, fmt.Errorf("stat %s: %s", path, strings.TrimSpace(res.Stderr))
	}
	parts := strings.Split(strings.TrimSpace(res.Stdout), "|")
	if len(parts) < 7 {
		return FileInfo{}, fmt.Errorf("stat %s: unexpected output %q", path, res.Stdout)
	}
	size, _ := strconv.ParseInt(parts[1], 10, 64)
	modeHex, _ := strconv.ParseUint(parts[2], 16, 32)
	mtime, _ := strconv.ParseInt(parts[3], 10, 64)
	uid, _ := strconv.Atoi(parts[4])
	gid, _ := strconv.Atoi(parts[5])
	return FileInfo{
		Name:    filepath.Base(parts[0]),
		Size:    size,
		Mode:    uint32(modeHex),
		ModTime: time.Unix(mtime, 0),
		IsDir:   strings.Contains(parts[6], "directory"),
		UID:     uid,
		GID:     gid,
	}, nil
}

// Hostname implements Runner.
func (s *SSH) Hostname(ctx context.Context) (string, error) {
	res, err := s.Run(ctx, "hostname")
	if err != nil {
		return "", err
	}
	return res.Trim(), nil
}

// shellQuote wraps a string in single quotes, escaping embedded single quotes,
// safely for use in /bin/sh -c.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func buildAuthMethods(cfg SSHConfig) ([]ssh.AuthMethod, error) {
	var auths []ssh.AuthMethod
	if cfg.KeyPath != "" {
		key, err := os.ReadFile(cfg.KeyPath)
		if err != nil {
			return nil, fmt.Errorf("read key %s: %w", cfg.KeyPath, err)
		}
		signer, err := ssh.ParsePrivateKey(key)
		if err != nil {
			return nil, fmt.Errorf("parse key %s: %w", cfg.KeyPath, err)
		}
		auths = append(auths, ssh.PublicKeys(signer))
	}
	if cfg.Password != "" {
		auths = append(auths, ssh.Password(cfg.Password))
	}
	if len(auths) == 0 {
		return nil, errors.New("ssh: no authentication method provided (--ssh-key or --ssh-password-stdin required)")
	}
	return auths, nil
}

func buildHostKeyCallback(knownHostsFile string) (ssh.HostKeyCallback, error) {
	if knownHostsFile == "" {
		// TOFU-style: accept any host key. The caller has been warned via the
		// CLI flag default; for stricter use, pass --known-hosts.
		return ssh.InsecureIgnoreHostKey(), nil //nolint:gosec
	}
	cb, err := knownHostsCallback(knownHostsFile)
	if err != nil {
		return nil, fmt.Errorf("known_hosts: %w", err)
	}
	return cb, nil
}
