package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"

	"github.com/forgekeep/nebula-mesh/internal/cli"
	"github.com/forgekeep/nebula-mesh/internal/cliargs"
	"github.com/forgekeep/nebula-mesh/internal/version"
)

// Match the sample management listener without ambiguous hostname resolution.
const defaultManagementServerURL = "http://127.0.0.1:8080"

// Populated at build time via -ldflags (see .goreleaser.yml).
var (
	versionStr = "dev"
	commit     = "none"
	date       = "unknown"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) < 2 {
		printUsage()
		return fmt.Errorf("no command specified")
	}

	switch os.Args[1] {
	case "init":
		return runInit(os.Args[2:])
	case "serve":
		return runServe(os.Args[2:])
	case "host":
		return runHost(os.Args[2:])
	case "network":
		return runNetwork(os.Args[2:])
	case "user":
		return runUser(os.Args[2:])
	case "apikey":
		return runAPIKey(os.Args[2:])
	case "ca":
		return runCA(os.Args[2:])
	case "ops":
		return runOps(os.Args[2:])
	case "version", "--version", "-v":
		version.Print(os.Stdout, "nebula-mgmt", versionStr, commit, date)
		return nil
	default:
		printUsage()
		return argGuard.UnknownCommand("command")
	}
}

// argGuard carries this binary's usage hint into every argument-shape error.
var argGuard = cliargs.New("run `nebula-mgmt` with no arguments for usage")

func printUsage() {
	fmt.Fprintln(os.Stderr, "usage: nebula-mgmt <command> [flags]")
	fmt.Fprintln(os.Stderr, "commands: init, serve, host, network, user, apikey, ca, ops, version")
	fmt.Fprintln(os.Stderr, "  host <create|list|delete|block|unblock>")
	fmt.Fprintln(os.Stderr, "  network <create|list>")
	fmt.Fprintln(os.Stderr, "  user <create|list|disable|enable>")
	fmt.Fprintln(os.Stderr, "  apikey <create|revoke>")
	fmt.Fprintln(os.Stderr, "  ca <create|import|list|delete|rotate>")
	fmt.Fprintln(os.Stderr, "  ops <mint-admin-key|reset-totp|backup|restore>")
}

func runInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	configPath := fs.String("config", "", "config file path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := argGuard.RejectPositional(fs); err != nil {
		return err
	}
	return cli.Init(*configPath)
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	configPath := fs.String("config", "", "config file path (required)")
	insecureHTTP := fs.Bool("insecure-http", false, "allow serving plaintext HTTP on a non-loopback address (overrides allow_insecure_http; credentials transit in cleartext)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := argGuard.RejectPositional(fs); err != nil {
		return err
	}
	if *configPath == "" {
		return fmt.Errorf("--config is required")
	}
	return cli.Serve(*configPath, *insecureHTTP)
}

func runHost(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: nebula-mgmt host <create|list|delete|block|unblock>")
	}

	switch args[0] {
	case "create":
		return runHostCreate(args[1:])
	case "list":
		return runHostList(args[1:])
	case "delete":
		return runHostAction(args[1:], "host delete", cli.HostDelete)
	case "block":
		return runHostAction(args[1:], "host block", cli.HostBlock)
	case "unblock":
		return runHostAction(args[1:], "host unblock", cli.HostUnblock)
	default:
		return argGuard.UnknownCommand("host subcommand")
	}
}

func runHostAction(args []string, name string, action func(serverURL, apiKey, hostID string) error) error {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	server := fs.String("server", defaultManagementServerURL, "management server URL")
	apiKeyFile := fs.String("api-key-file", "", "private file containing the operator API key")
	id := fs.String("id", "", "host ID")
	if err := parseRemoteFlags(fs, args); err != nil {
		return err
	}
	if err := argGuard.RejectPositional(fs); err != nil {
		return err
	}
	if *id == "" {
		return fmt.Errorf("--id is required")
	}
	apiKey, err := readAPIKey(*apiKeyFile)
	if err != nil {
		return err
	}
	return action(*server, apiKey, *id)
}

func runHostCreate(args []string) error {
	fs := flag.NewFlagSet("host create", flag.ExitOnError)
	server := fs.String("server", defaultManagementServerURL, "management server URL")
	apiKeyFile := fs.String("api-key-file", "", "private file containing the operator API key")
	networkID := fs.String("network", "", "network ID")
	name := fs.String("name", "", "host name")
	nebulaIP := fs.String("ip", "", "nebula IP")
	role := fs.String("role", "host", "host role (host, lighthouse, relay)")
	groups := fs.String("groups", "", "comma-separated groups")
	publicIP := fs.String("public-ip", "", "public IP (for lighthouse/relay)")
	listenPort := fs.Int("listen-port", 0, "listen port (for lighthouse/relay)")
	if err := parseRemoteFlags(fs, args); err != nil {
		return err
	}
	if err := argGuard.RejectPositional(fs); err != nil {
		return err
	}

	if *name == "" || *nebulaIP == "" || *networkID == "" {
		return fmt.Errorf("--name, --ip, and --network are required")
	}

	var groupList []string
	if *groups != "" {
		groupList = strings.Split(*groups, ",")
	}

	apiKey, err := readAPIKey(*apiKeyFile)
	if err != nil {
		return err
	}
	return cli.HostCreate(*server, apiKey, *networkID, *name, *nebulaIP, *role, groupList, *publicIP, *listenPort)
}

func runHostList(args []string) error {
	fs := flag.NewFlagSet("host list", flag.ExitOnError)
	server := fs.String("server", defaultManagementServerURL, "management server URL")
	apiKeyFile := fs.String("api-key-file", "", "private file containing the operator API key")
	networkID := fs.String("network", "", "filter by network ID")
	if err := parseRemoteFlags(fs, args); err != nil {
		return err
	}
	if err := argGuard.RejectPositional(fs); err != nil {
		return err
	}

	apiKey, err := readAPIKey(*apiKeyFile)
	if err != nil {
		return err
	}
	return cli.HostList(*server, apiKey, *networkID)
}

func runNetwork(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: nebula-mgmt network <create|list>")
	}

	switch args[0] {
	case "create":
		return runNetworkCreate(args[1:])
	case "list":
		return runNetworkList(args[1:])
	default:
		return argGuard.UnknownCommand("network subcommand")
	}
}

func runNetworkCreate(args []string) error {
	fs := flag.NewFlagSet("network create", flag.ExitOnError)
	server := fs.String("server", defaultManagementServerURL, "management server URL")
	apiKeyFile := fs.String("api-key-file", "", "private file containing the operator API key")
	name := fs.String("name", "", "network name")
	cidr := fs.String("cidr", "", "network CIDR")
	if err := parseRemoteFlags(fs, args); err != nil {
		return err
	}
	if err := argGuard.RejectPositional(fs); err != nil {
		return err
	}

	if *name == "" || *cidr == "" {
		return fmt.Errorf("--name and --cidr are required")
	}

	apiKey, err := readAPIKey(*apiKeyFile)
	if err != nil {
		return err
	}
	return cli.NetworkCreate(*server, apiKey, *name, *cidr)
}

func runUser(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: nebula-mgmt user <create|list|disable|enable>")
	}
	switch args[0] {
	case "create":
		return runUserCreate(args[1:])
	case "list":
		return runUserList(args[1:])
	case "disable":
		return runHostAction(args[1:], "user disable", cli.UserDisable)
	case "enable":
		return runHostAction(args[1:], "user enable", cli.UserEnable)
	default:
		return argGuard.UnknownCommand("user subcommand")
	}
}

func runUserCreate(args []string) error {
	fs := flag.NewFlagSet("user create", flag.ExitOnError)
	server := fs.String("server", defaultManagementServerURL, "management server URL")
	apiKeyFile := fs.String("api-key-file", "", "private file containing the operator API key")
	username := fs.String("username", "", "operator username")
	passwordFile := fs.String("password-file", "", "private file containing the new operator password")
	displayName := fs.String("display-name", "", "operator display name")
	role := fs.String("role", "admin", "operator role")
	if err := parseRemoteFlags(fs, args); err != nil {
		return err
	}
	if err := argGuard.RejectPositional(fs); err != nil {
		return err
	}
	apiKey, err := readAPIKey(*apiKeyFile)
	if err != nil {
		return err
	}
	password, err := readCredentialFile(*passwordFile, "--password-file")
	if err != nil {
		return err
	}
	return cli.UserCreate(*server, apiKey, *username, password, *displayName, *role)
}

func runUserList(args []string) error {
	fs := flag.NewFlagSet("user list", flag.ExitOnError)
	server := fs.String("server", defaultManagementServerURL, "management server URL")
	apiKeyFile := fs.String("api-key-file", "", "private file containing the operator API key")
	if err := parseRemoteFlags(fs, args); err != nil {
		return err
	}
	if err := argGuard.RejectPositional(fs); err != nil {
		return err
	}
	apiKey, err := readAPIKey(*apiKeyFile)
	if err != nil {
		return err
	}
	return cli.UserList(*server, apiKey)
}

func runCA(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: nebula-mgmt ca <create|import|list|delete|rotate>")
	}
	switch args[0] {
	case "create":
		return runCACreate(args[1:])
	case "import":
		return runCAImport(args[1:])
	case "list":
		return runCAList(args[1:])
	case "delete":
		return runHostAction(args[1:], "ca delete", cli.CADelete)
	case "rotate":
		return runCARotate(args[1:])
	default:
		return argGuard.UnknownCommand("ca subcommand")
	}
}

func runCAImport(args []string) error {
	fs := flag.NewFlagSet("ca import", flag.ExitOnError)
	server := fs.String("server", "", "management server HTTPS URL (required)")
	apiKeyFile := fs.String("api-key-file", "", "private file containing the operator API key")
	name := fs.String("name", "", "managed CA name")
	certFile := fs.String("cert-file", "", "existing Nebula CA certificate PEM")
	keyFile := fs.String("key-file", "", "existing Nebula CA signing private key PEM")
	passphraseFile := fs.String("passphrase-file", "", "file containing the encrypted key passphrase; never passed in argv")
	if err := parseRemoteFlags(fs, args); err != nil {
		return err
	}
	if err := argGuard.RejectPositional(fs); err != nil {
		return err
	}
	if *server == "" {
		return fmt.Errorf("--server is required for ca import (HTTPS URL)")
	}
	apiKey, err := readAPIKey(*apiKeyFile)
	if err != nil {
		return err
	}
	return cli.CAImport(*server, apiKey, *name, *certFile, *keyFile, *passphraseFile)
}

func runCACreate(args []string) error {
	fs := flag.NewFlagSet("ca create", flag.ExitOnError)
	server := fs.String("server", defaultManagementServerURL, "management server URL")
	apiKeyFile := fs.String("api-key-file", "", "private file containing a real operator API key (not the legacy config key)")
	name := fs.String("name", "", "CA name")
	duration := fs.String("duration", "8760h", "CA lifetime, Go duration string (default 1 year)")
	if err := parseRemoteFlags(fs, args); err != nil {
		return err
	}
	if err := argGuard.RejectPositional(fs); err != nil {
		return err
	}
	if *name == "" {
		return fmt.Errorf("--name is required")
	}
	apiKey, err := readAPIKey(*apiKeyFile)
	if err != nil {
		return err
	}
	return cli.CACreate(*server, apiKey, *name, *duration)
}

func runCAList(args []string) error {
	fs := flag.NewFlagSet("ca list", flag.ExitOnError)
	server := fs.String("server", defaultManagementServerURL, "management server URL")
	apiKeyFile := fs.String("api-key-file", "", "private file containing the operator API key")
	if err := parseRemoteFlags(fs, args); err != nil {
		return err
	}
	if err := argGuard.RejectPositional(fs); err != nil {
		return err
	}
	apiKey, err := readAPIKey(*apiKeyFile)
	if err != nil {
		return err
	}
	return cli.CAList(*server, apiKey)
}

func runCARotate(args []string) error {
	fs := flag.NewFlagSet("ca rotate", flag.ExitOnError)
	server := fs.String("server", defaultManagementServerURL, "management server URL")
	apiKeyFile := fs.String("api-key-file", "", "private file containing the operator API key")
	if err := parseRemoteFlags(fs, args); err != nil {
		return err
	}
	// `ca rotate` is the one command that takes a positional operand: exactly
	// one CA id. More than one means a mistyped flag was swallowed as an
	// operand, which would otherwise rotate the wrong CA.
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: nebula-mgmt ca rotate [flags] <id>")
	}
	id := fs.Arg(0)
	apiKey, err := readAPIKey(*apiKeyFile)
	if err != nil {
		return err
	}
	return cli.CARotate(*server, apiKey, id)
}

func runAPIKey(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: nebula-mgmt apikey <create|revoke>")
	}
	switch args[0] {
	case "create":
		return runAPIKeyCreate(args[1:])
	case "revoke":
		return runAPIKeyRevoke(args[1:])
	default:
		return argGuard.UnknownCommand("apikey subcommand")
	}
}

func runAPIKeyCreate(args []string) error {
	fs := flag.NewFlagSet("apikey create", flag.ExitOnError)
	server := fs.String("server", defaultManagementServerURL, "management server URL")
	apiKeyFile := fs.String("api-key-file", "", "private file containing the operator API key")
	operator := fs.String("operator", "", "operator ID")
	name := fs.String("name", "", "key name (optional)")
	if err := parseRemoteFlags(fs, args); err != nil {
		return err
	}
	if err := argGuard.RejectPositional(fs); err != nil {
		return err
	}
	if *operator == "" {
		return fmt.Errorf("--operator is required")
	}
	apiKey, err := readAPIKey(*apiKeyFile)
	if err != nil {
		return err
	}
	return cli.APIKeyCreate(*server, apiKey, *operator, *name)
}

func runAPIKeyRevoke(args []string) error {
	fs := flag.NewFlagSet("apikey revoke", flag.ExitOnError)
	server := fs.String("server", defaultManagementServerURL, "management server URL")
	apiKeyFile := fs.String("api-key-file", "", "private file containing the operator API key")
	operator := fs.String("operator", "", "operator ID")
	id := fs.String("id", "", "API key ID")
	if err := parseRemoteFlags(fs, args); err != nil {
		return err
	}
	if err := argGuard.RejectPositional(fs); err != nil {
		return err
	}
	if *operator == "" || *id == "" {
		return fmt.Errorf("--operator and --id are required")
	}
	apiKey, err := readAPIKey(*apiKeyFile)
	if err != nil {
		return err
	}
	return cli.APIKeyRevoke(*server, apiKey, *operator, *id)
}

func runNetworkList(args []string) error {
	fs := flag.NewFlagSet("network list", flag.ExitOnError)
	server := fs.String("server", defaultManagementServerURL, "management server URL")
	apiKeyFile := fs.String("api-key-file", "", "private file containing the operator API key")
	if err := parseRemoteFlags(fs, args); err != nil {
		return err
	}
	if err := argGuard.RejectPositional(fs); err != nil {
		return err
	}

	apiKey, err := readAPIKey(*apiKeyFile)
	if err != nil {
		return err
	}
	return cli.NetworkList(*server, apiKey)
}

func runOps(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: nebula-mgmt ops <mint-admin-key|reset-totp|backup|restore>")
	}
	switch args[0] {
	case "mint-admin-key":
		return runOpsMintAdminKey(args[1:])
	case "reset-totp":
		return runOpsResetTOTP(args[1:])
	case "backup":
		return runOpsBackup(args[1:])
	case "restore":
		return runOpsRestore(args[1:])
	default:
		return argGuard.UnknownCommand("ops subcommand")
	}
}

func runOpsBackup(args []string) error {
	fs := flag.NewFlagSet("ops backup", flag.ExitOnError)
	configPath := fs.String("config", "", "config file path (required)")
	output := fs.String("output", "", "backup archive path (required)")
	passphraseStdin := fs.Bool("passphrase-stdin", false, "read the archive encryption passphrase from standard input")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := argGuard.RejectPositional(fs); err != nil {
		return err
	}
	if *configPath == "" || *output == "" {
		return fmt.Errorf("--config and --output are required")
	}
	return withBackupPassphrase(*passphraseStdin, func(passphrase []byte) error {
		return cli.OpsBackup(*configPath, *output, passphrase, versionStr)
	})
}

func runOpsRestore(args []string) error {
	fs := flag.NewFlagSet("ops restore", flag.ExitOnError)
	configPath := fs.String("config", "", "config file path (required)")
	input := fs.String("input", "", "backup archive path (required)")
	passphraseStdin := fs.Bool("passphrase-stdin", false, "read the passphrase from standard input and require an encrypted archive")
	force := fs.Bool("force", false, "replace an existing database after validation (preserved as <db>.pre-restore)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := argGuard.RejectPositional(fs); err != nil {
		return err
	}
	if *configPath == "" || *input == "" {
		return fmt.Errorf("--config and --input are required")
	}
	return withBackupPassphrase(*passphraseStdin, func(passphrase []byte) error {
		return cli.OpsRestore(*configPath, *input, passphrase, *force)
	})
}

func withBackupPassphrase(fromStdin bool, run func([]byte) error) error {
	if !fromStdin {
		return run(nil)
	}
	if term.IsTerminal(int(os.Stdin.Fd())) { // #nosec G115 -- file descriptor fits the platform int
		return fmt.Errorf("--passphrase-stdin requires redirected or piped input; do not type the passphrase into a terminal")
	}
	const maxPassphraseBytes = 64 << 10
	buf := make([]byte, maxPassphraseBytes+1)
	defer clear(buf)
	n, err := io.ReadFull(os.Stdin, buf)
	switch err {
	case io.EOF:
		return fmt.Errorf("--passphrase-stdin input is empty")
	case io.ErrUnexpectedEOF:
		return run(buf[:n])
	case nil:
		return fmt.Errorf("--passphrase-stdin input exceeds %d bytes", maxPassphraseBytes)
	default:
		return fmt.Errorf("read backup passphrase: %w", err)
	}
}

func runOpsMintAdminKey(args []string) error {
	fs := flag.NewFlagSet("ops mint-admin-key", flag.ExitOnError)
	configPath := fs.String("config", "", "config file path (required)")
	outputPath := fs.String("output", "", "new file in a private directory (required for non-terminal output)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := argGuard.RejectPositional(fs); err != nil {
		return err
	}
	if *configPath == "" {
		return fmt.Errorf("--config is required")
	}
	return cli.OpsMintAdminKey(*configPath, *outputPath)
}

func runOpsResetTOTP(args []string) error {
	fs := flag.NewFlagSet("ops reset-totp", flag.ExitOnError)
	configPath := fs.String("config", "", "config file path (required)")
	username := fs.String("username", "", "operator username (required)")
	confirm := fs.Bool("confirm", false, "confirm disabling TOTP and revoking all sessions")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := argGuard.RejectPositional(fs); err != nil {
		return err
	}
	if *configPath == "" || *username == "" {
		return fmt.Errorf("--config and --username are required")
	}
	return cli.OpsResetTOTP(*configPath, *username, *confirm)
}
