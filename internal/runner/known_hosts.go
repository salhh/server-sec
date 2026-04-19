package runner

import (
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// knownHostsCallback returns a HostKeyCallback that validates against the
// given known_hosts file (e.g. ~/.ssh/known_hosts).
func knownHostsCallback(path string) (ssh.HostKeyCallback, error) {
	return knownhosts.New(path)
}
