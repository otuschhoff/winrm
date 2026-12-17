// Package cliauth provides shared CLI file-loading and Kerberos/TLS helper
// utilities used by cmd/winrm and cmd/winrm-events.
package cliauth

import (
	"fmt"
	"os"
	"strings"

	"github.com/otuschhoff/gokrb5/v9/config"

	"github.com/otuschhoff/winrm"
)

// TLSFiles holds optional PEM-encoded CA, client certificate, and client key bytes.
type TLSFiles struct {
	CA   []byte
	Cert []byte
	Key  []byte
}

// KerberosOptions configures a Kerberos WinRM transport decorator.
type KerberosOptions struct {
	User      string
	Password  string
	Realm     string
	KrbConfig string
	CCache    string
	Keytab    string
	SPNHost   string
}

// ReadOptionalFile reads a user-configured file if path is non-empty.
func ReadOptionalFile(path, label string) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path) //nolint:gosec // File path is explicitly configured by the CLI user.
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", label, err)
	}
	return data, nil
}

// LoadTLSFiles loads optional CA, client certificate, and client key PEM files.
func LoadTLSFiles(caPath, certPath, keyPath string) (TLSFiles, error) {
	ca, err := ReadOptionalFile(caPath, "CA certificate")
	if err != nil {
		return TLSFiles{}, err
	}
	cert, err := ReadOptionalFile(certPath, "client certificate")
	if err != nil {
		return TLSFiles{}, err
	}
	key, err := ReadOptionalFile(keyPath, "client private key")
	if err != nil {
		return TLSFiles{}, err
	}
	return TLSFiles{CA: ca, Cert: cert, Key: key}, nil
}

// ReadPassword reads a password from path (stripping trailing CR/LF) or falls
// back to the WINRM_PASSWORD environment variable when path is empty.
func ReadPassword(path string) (string, error) {
	if strings.TrimSpace(path) != "" {
		raw, err := os.ReadFile(path) //nolint:gosec // Password file path is explicitly provided by the CLI user.
		if err != nil {
			return "", fmt.Errorf("read password file: %w", err)
		}
		return strings.TrimRight(string(raw), "\r\n"), nil
	}
	return os.Getenv("WINRM_PASSWORD"), nil
}

// BuildKerberosDecorator builds a winrm.Transporter factory for Kerberos
// authentication, extracting an inline @REALM from User or falling back to
// krb5.conf's default_realm when Realm is empty.
func BuildKerberosDecorator(opts KerberosOptions) (func() winrm.Transporter, error) {
	username, realm, found := strings.Cut(opts.User, "@")
	if found && opts.Realm == "" {
		opts.Realm = realm
	}
	if opts.Realm == "" && opts.KrbConfig != "" {
		cfg, err := config.Load(opts.KrbConfig)
		if err != nil {
			return nil, fmt.Errorf("load Kerberos configuration %q: %w", opts.KrbConfig, err)
		}
		opts.Realm = cfg.LibDefaults.DefaultRealm
	}
	return func() winrm.Transporter {
		return &winrm.ClientKerberos{
			Username:          username,
			Password:          opts.Password,
			Realm:             opts.Realm,
			KrbConf:           opts.KrbConfig,
			KrbCCache:         opts.CCache,
			KrbKeytab:         opts.Keytab,
			SPN:               "HTTP/" + opts.SPNHost,
			MessageEncryption: winrm.KerberosEncryptionAuto,
		}
	}, nil
}
