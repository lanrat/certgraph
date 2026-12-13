package driver

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"sync"
)

// redacted replaces secret values in RedactArgs output.
const redacted = "REDACTED"

var (
	secretFlagsLock sync.RWMutex
	secretFlags     = make(map[string]bool)
)

// Secret is a credential, such as an API key, that a driver accepts from a
// command line flag or from an environment variable. The environment variable
// is preferred: flags are visible to other users in the process list and are
// saved in shell history.
//
// Secret values are never printed: the flag shows no default in -help, and
// RedactArgs hides the flag's value.
type Secret struct {
	flagName string
	envName  string
	value    string
}

// NewSecret defines a string flag on flag.CommandLine for a secret that can also
// be set with the environment variable envName, and marks the flag as secret so
// RedactArgs hides it. Call it from a package-level var, like flag.String.
func NewSecret(flagName, envName, usage string) *Secret {
	s := &Secret{flagName: flagName, envName: envName}
	flag.StringVar(&s.value, flagName, "", fmt.Sprintf("%s (or set $%s)", usage, envName))
	secretFlagsLock.Lock()
	secretFlags[flagName] = true
	secretFlagsLock.Unlock()
	return s
}

// Value returns the secret: the flag's value if the flag was set, otherwise the
// value of the environment variable. It returns "" when neither is set.
func (s *Secret) Value() string {
	if s.value != "" {
		return s.value
	}
	return os.Getenv(s.envName)
}

// FlagName returns the name of the secret's command line flag, without dashes.
func (s *Secret) FlagName() string {
	return s.flagName
}

// EnvName returns the name of the secret's environment variable.
func (s *Secret) EnvName() string {
	return s.envName
}

// isSecretFlag reports whether name was defined with NewSecret.
func isSecretFlag(name string) bool {
	secretFlagsLock.RLock()
	defer secretFlagsLock.RUnlock()
	return secretFlags[name]
}

// RedactArgs returns a copy of args, such as os.Args, with the value of every
// flag defined by NewSecret replaced by "REDACTED". It understands the forms the
// flag package accepts: -name value, -name=value, --name value and --name=value.
func RedactArgs(args []string) []string {
	out := make([]string, len(args))
	copy(out, args)
	for i := 0; i < len(out); i++ {
		arg := out[i]
		if arg == "--" {
			break // everything after is positional
		}
		if len(arg) < 2 || arg[0] != '-' {
			continue
		}
		name := strings.TrimPrefix(strings.TrimPrefix(arg, "-"), "-")
		value := ""
		hasValue := false
		if eq := strings.Index(name, "="); eq >= 0 {
			name, value, hasValue = name[:eq], name[eq+1:], true
		}
		if !isSecretFlag(name) {
			continue
		}
		if hasValue {
			if value != "" {
				out[i] = arg[:len(arg)-len(value)] + redacted
			}
			continue
		}
		// the value is the next argument
		if i+1 < len(out) {
			out[i+1] = redacted
			i++
		}
	}
	return out
}
