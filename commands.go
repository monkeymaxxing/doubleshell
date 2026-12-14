package main

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"golang.org/x/sys/unix"
)

var agentIdleTimeout = idleTimeout

// version is the release version. The release build sets it with
// -ldflags "-X main.version=VERSION".
var version = "0.1.0-dev"

type commandSpec struct {
	name           string
	synopsis       string
	description    string
	requiresConfig bool
}

var commands = []commandSpec{
	{
		name:           "proxy-ssh",
		synopsis:       "--wireguard-config FILE proxy-ssh HOST PORT",
		description:    "Carry an OpenSSH stream over WireGuard",
		requiresConfig: true,
	},
	{
		name:           "list-machines",
		synopsis:       "--wireguard-config FILE list-machines",
		description:    "Show peers and last WireGuard handshake",
		requiresConfig: true,
	},
	{
		name:        "create-wireguard-key",
		synopsis:    "create-wireguard-key [--replace-existing-key]",
		description: "Create and save this laptop's WireGuard key",
	},
	{
		name:        "show-wireguard-public-key",
		synopsis:    "show-wireguard-public-key",
		description: "Print this laptop's WireGuard public key",
	},
	{
		name:        "create-server-wireguard-key",
		synopsis:    "create-server-wireguard-key",
		description: "Generate a server WireGuard key pair as JSON",
	},
	{
		name:        "create-preshared-key",
		synopsis:    "create-preshared-key",
		description: "Generate a WireGuard preshared key",
	},
	{
		name:        "version",
		synopsis:    "version",
		description: "Print the doubleshell version",
	},
}

func findCommand(name string) (commandSpec, bool) {
	for _, spec := range commands {
		if spec.name == name {
			return spec, true
		}
	}
	return commandSpec{}, false
}

func usageText() string {
	var b strings.Builder
	b.WriteString("usage:")
	for _, spec := range commands {
		fmt.Fprintf(&b, "\n  doubleshell %s", spec.synopsis)
	}
	return b.String()
}

func helpText() string {
	var b strings.Builder
	b.WriteString(usageText())
	b.WriteString("\n\ncommands:\n")
	table := tabwriter.NewWriter(&b, 0, 0, 3, ' ', 0)
	for _, spec := range commands {
		fmt.Fprintf(table, "  %s\t%s\n", spec.name, spec.description)
	}
	table.Flush()
	b.WriteString("\n--wireguard-config FILE names a wg-quick file. Without PrivateKey in\n[Interface], the file uses the key that create-wireguard-key saved.")
	return b.String()
}

func commandHelpText(spec commandSpec) string {
	return fmt.Sprintf("usage: doubleshell %s\n\n%s.", spec.synopsis, spec.description)
}

func hasHelpFlag(args []string) bool {
	for _, arg := range args {
		if arg == "-h" || arg == "--help" || arg == "-help" {
			return true
		}
	}
	return false
}

func hasWireGuardConfigFlag(args []string) bool {
	for _, arg := range args {
		if arg == "--wireguard-config" || arg == "-wireguard-config" ||
			strings.HasPrefix(arg, "--wireguard-config=") || strings.HasPrefix(arg, "-wireguard-config=") {
			return true
		}
	}
	return false
}

type cliIO struct {
	in       io.Reader
	out      io.Writer
	errOut   io.Writer
	outTTY   bool
	outColor bool
	errColor bool
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	_, err := unix.IoctlGetWinsize(int(f.Fd()), unix.TIOCGWINSZ)
	return err == nil
}

func useColor(tty bool) bool {
	return tty && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"
}

func dimText(text string, color bool) string {
	if !color || text == "" {
		return text
	}
	return "\x1b[2m" + text + "\x1b[0m"
}

func run(args []string, input io.Reader, output io.Writer) error {
	outTTY := isTerminal(output)
	return runCLI(args, cliIO{
		in:       input,
		out:      output,
		errOut:   os.Stderr,
		outTTY:   outTTY,
		outColor: useColor(outTTY),
		errColor: useColor(isTerminal(os.Stderr)),
	})
}

func runCLI(args []string, streams cliIO) error {
	flags := flag.NewFlagSet("doubleshell", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	configPath := flags.String("wireguard-config", "", "read this wg-quick file")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(streams.out, helpText())
			return nil
		}
		return fmt.Errorf("%w\n\n%s", err, usageText())
	}
	args = flags.Args()
	if len(args) == 0 {
		return fmt.Errorf("missing command\n\n%s", usageText())
	}
	if args[0] == "agent" && os.Getenv(internalAgentEnv) == "1" {
		// The client starts the agent with the canonical file path; see dialAgent.
		return runAgent(*configPath)
	}
	spec, ok := findCommand(args[0])
	if !ok {
		return fmt.Errorf("unknown command %q\n\n%s", args[0], usageText())
	}
	if hasHelpFlag(args[1:]) {
		fmt.Fprintln(streams.out, commandHelpText(spec))
		return nil
	}
	if hasWireGuardConfigFlag(args[1:]) {
		if spec.requiresConfig {
			return fmt.Errorf("--wireguard-config must come before %s\n  hint: doubleshell %s", spec.name, spec.synopsis)
		}
		return fmt.Errorf("%s does not take --wireguard-config\n  hint: doubleshell %s", spec.name, spec.synopsis)
	}
	request := agentRequest{Command: args[0]}
	switch args[0] {
	case "create-wireguard-key":
		replace := len(args) == 2 && args[1] == "--replace-existing-key"
		if len(args) != 1 && !replace {
			return fmt.Errorf("usage: doubleshell %s", spec.synopsis)
		}
		return createKey(streams, replace)
	case "show-wireguard-public-key":
		if len(args) != 1 {
			return fmt.Errorf("usage: doubleshell %s", spec.synopsis)
		}
		return showPublicKey(streams.out)
	case "version":
		if len(args) != 1 {
			return fmt.Errorf("usage: doubleshell %s", spec.synopsis)
		}
		fmt.Fprintf(streams.out, "doubleshell %s\n", version)
		return nil
	case "create-server-wireguard-key":
		if len(args) != 1 {
			return fmt.Errorf("usage: doubleshell %s", spec.synopsis)
		}
		return printServerKey(streams.out)
	case "create-preshared-key":
		if len(args) != 1 {
			return fmt.Errorf("usage: doubleshell %s", spec.synopsis)
		}
		return printPresharedKey(streams.out)
	case "proxy-ssh":
		if len(args) != 3 {
			return fmt.Errorf("usage: doubleshell %s", spec.synopsis)
		}
		port, err := strconv.ParseUint(args[2], 10, 16)
		if err != nil || port == 0 {
			return fmt.Errorf("%s, SSH port %s: must be from 1 to 65535", args[1], args[2])
		}
		request.Host, request.Port = args[1], uint16(port)
	case "list-machines":
		if len(args) != 1 {
			return fmt.Errorf("usage: doubleshell %s", spec.synopsis)
		}
	}
	if *configPath == "" {
		return fmt.Errorf("%s needs --wireguard-config FILE before the command, naming a wg-quick file", args[0])
	}
	absPath, err := filepath.Abs(*configPath)
	source := absPath
	if err == nil {
		// The resolved path identifies the agent, so every name for one file shares it.
		source, err = filepath.EvalSymlinks(absPath)
	}
	if err != nil {
		return request.describe(fmt.Errorf("read %s: %w", *configPath, pathErrorReason(err, *configPath, absPath)))
	}
	return runClient(source, request, streams)
}

// runAgent is the detached agent process. It reports startup on file
// descriptor 3, which the starting client reads.
func runAgent(source string) error {
	startup := os.NewFile(3, "agent-startup")
	defer startup.Close()
	ready := func(err error) {
		response := agentResponse{}
		if err != nil {
			response.Error = err.Error()
		}
		json.NewEncoder(startup).Encode(response)
		startup.Close()
	}
	socket, err := socketPath(source)
	if err != nil {
		ready(err)
		return err
	}
	return (&agent{source: source, idle: agentIdleTimeout}).serve(socket, ready)
}

// runClient sends one request to the agent and then prints the machine list
// or carries the SSH stream.
func runClient(source string, request agentRequest, streams cliIO) error {
	for {
		stream, err := dialAgent(source)
		if err != nil {
			return request.describe(err)
		}
		defer stream.Close()
		if err := json.NewEncoder(stream).Encode(request); err != nil {
			return request.describe(err)
		}
		reader := bufio.NewReader(stream)
		line, err := reader.ReadString('\n')
		if err != nil {
			return request.describe(fmt.Errorf("read doubleshell agent response: %w", err))
		}
		var response agentResponse
		if err := json.Unmarshal([]byte(line), &response); err != nil {
			return request.describe(err)
		}
		if response.RestartAgent {
			stream.Close()
			continue // No SSH input has been consumed; the old device is fully closed.
		}
		if response.Error != "" {
			return errors.New(response.Error)
		}
		if request.Command == "list-machines" {
			return printMachines(streams.out, response.Machines, streams.outTTY, streams.outColor, time.Now())
		}
		if err := carrySSH(stream, reader, streams.in, streams.out); err != nil {
			return request.describe(err)
		}
		return nil
	}
}

func formatRelativeAge(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	d = d.Round(time.Second)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(d/time.Second))
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d/time.Minute))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh ago", int(d/time.Hour))
	default:
		return fmt.Sprintf("%dd ago", int(d/(24*time.Hour)))
	}
}

func printMachines(output io.Writer, machines []machineStatus, tty, color bool, now time.Time) error {
	if !tty {
		if _, err := fmt.Fprintln(output, "wireguard_address\tendpoint\tlast_wireguard_handshake"); err != nil {
			return err
		}
		for _, m := range machines {
			handshake := "never"
			if !m.LastWireGuardHandshake.IsZero() {
				handshake = m.LastWireGuardHandshake.UTC().Format("2006-01-02T15:04:05.999999999Z07:00")
			}
			if _, err := fmt.Fprintf(output, "%s\t%s\t%s\n", m.Address, m.Endpoint, handshake); err != nil {
				return err
			}
		}
		return nil
	}
	if len(machines) == 0 {
		_, err := fmt.Fprintln(output, "No machines configured.")
		return err
	}
	table := tabwriter.NewWriter(output, 0, 0, 3, ' ', 0)
	if _, err := fmt.Fprintln(table, "WIREGUARD ADDRESS\tENDPOINT\tLAST HANDSHAKE"); err != nil {
		return err
	}
	for _, m := range machines {
		handshake := dimText("never", color)
		if !m.LastWireGuardHandshake.IsZero() {
			rounded := m.LastWireGuardHandshake.UTC().Round(time.Second)
			handshake = fmt.Sprintf("%s (%s)", rounded.Format("2006-01-02 15:04:05 UTC"), formatRelativeAge(now.Sub(m.LastWireGuardHandshake)))
		}
		if _, err := fmt.Fprintf(table, "%s\t%s\t%s\n", m.Address, m.Endpoint, handshake); err != nil {
			return err
		}
	}
	return table.Flush()
}

// carrySSH copies standard input to the agent and the agent's bytes to
// standard output, until both directions end.
func carrySSH(stream *net.UnixConn, fromAgent io.Reader, input io.Reader, output io.Writer) error {
	copies := make(chan error, 2)
	outputEnded := make(chan struct{})
	go func() {
		_, err := io.Copy(stream, input)
		if err == nil {
			err = stream.CloseWrite()
		}
		var operation *net.OpError
		if errors.As(err, &operation) && operation.Op == "write" &&
			(errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, net.ErrClosed)) {
			select {
			case <-outputEnded:
				err = nil // OpenSSH already saw the server's output end.
			default:
			}
		}
		copies <- err
	}()
	go func() {
		_, err := io.Copy(output, fromAgent)
		if err == nil {
			close(outputEnded)
			// Closing standard output lets an idle OpenSSH see the end.
			if closer, ok := output.(io.Closer); ok {
				err = closer.Close()
			}
		}
		copies <- err
	}()
	for range 2 {
		if err := <-copies; err != nil {
			stream.Close() // Unblock the remaining network copy on failure.
			return err
		}
	}
	return nil
}

func printServerKey(output io.Writer) error {
	private, err := newWireGuardPrivateKey()
	if err != nil {
		return err
	}
	public := publicKey(private)
	enc := json.NewEncoder(output)
	enc.SetIndent("", "  ")
	return enc.Encode(struct {
		PrivateKey string `json:"private_key"`
		PublicKey  string `json:"public_key"`
	}{base64.StdEncoding.EncodeToString(private[:]), base64.StdEncoding.EncodeToString(public[:])})
}

func printPresharedKey(output io.Writer) error {
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return err
	}
	_, err := fmt.Fprintln(output, base64.StdEncoding.EncodeToString(key[:]))
	return err
}

func createKey(streams cliIO, replace bool) error {
	path, err := keyPath()
	if err != nil {
		return err
	}
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(directory)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("WireGuard key directory %s must not be a symlink", directory)
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return err
	}
	if replace {
		// Refuse symlinks before replacement. Write a fresh inode and rename so a
		// failed write cannot destroy the working private key.
		if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
			return fmt.Errorf("%s must be a regular private key file", path)
		}
	}
	private, err := newWireGuardPrivateKey()
	if err != nil {
		return err
	}
	var file *os.File
	if replace {
		file, err = os.CreateTemp(directory, ".wireguard_private_key-*")
	} else {
		file, err = os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	}
	if os.IsExist(err) {
		return fmt.Errorf(
			"%s already exists\n"+
				"  hint: run doubleshell show-wireguard-public-key to print its public key\n"+
				"  hint: use doubleshell create-wireguard-key --replace-existing-key only when replacing this laptop's key",
			path,
		)
	}
	if err != nil {
		return err
	}
	if replace {
		defer os.Remove(file.Name())
	}
	if err := file.Chmod(0600); err != nil {
		file.Close()
		return err
	}
	_, err = fmt.Fprintln(file, base64.StdEncoding.EncodeToString(private[:]))
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if replace {
		if err := os.Rename(file.Name(), path); err != nil {
			return err
		}
	}
	public := publicKey(private)
	if _, err := fmt.Fprintln(streams.out, base64.StdEncoding.EncodeToString(public[:])); err != nil {
		return err
	}
	if streams.outTTY && streams.errOut != nil {
		fmt.Fprintln(streams.errOut, dimText(fmt.Sprintf("Saved private key to %s (printed public key above).", path), streams.errColor))
	}
	return nil
}

func showPublicKey(output io.Writer) error {
	path, err := keyPath()
	if err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return fmt.Errorf("%s does not exist\n  hint: run doubleshell create-wireguard-key first", path)
	}
	if err != nil {
		return err
	}
	private, err := decodeKey(string(data))
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	public := publicKey(private)
	_, err = fmt.Fprintln(output, base64.StdEncoding.EncodeToString(public[:]))
	return err
}

func newWireGuardPrivateKey() ([32]byte, error) {
	var private [32]byte
	if _, err := rand.Read(private[:]); err != nil {
		return [32]byte{}, err
	}
	// WireGuard's genkey clamps the scalar before encoding the private key.
	private[0] &= 248
	private[31] = private[31]&127 | 64
	return private, nil
}
