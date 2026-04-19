// Package allchecks side-effect-imports every individual check package so
// that their init() registrations populate the global registry. Importing
// this package is the canonical way to load the full check suite.
package allchecks

import (
	_ "github.com/hardner/hardner/internal/checks/logs"
	_ "github.com/hardner/hardner/internal/checks/network"
	_ "github.com/hardner/hardner/internal/checks/persistence"
	_ "github.com/hardner/hardner/internal/checks/processes"
	_ "github.com/hardner/hardner/internal/checks/system"
	_ "github.com/hardner/hardner/internal/checks/users"
)
