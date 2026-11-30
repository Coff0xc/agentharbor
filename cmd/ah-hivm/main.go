// Command ah-hivm generates the Path C scenario bundle, scatters planted
// credentials into a guest root, and receives HMAC-signed guest events.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/Coff0xc/agentharbor/internal/hivm"
	"github.com/Coff0xc/agentharbor/internal/scenario"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: ah-hivm generate|scatter|ingest")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "generate":
		err = generate(os.Args[2:])
	case "scatter":
		err = scatter(os.Args[2:])
	case "ingest":
		err = ingest(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func generate(args []string) error {
	flags := flag.NewFlagSet("generate", flag.ExitOnError)
	out := flags.String("out", "bundle.json", "bundle path (contains plaintext artifacts)")
	secretsOut := flags.String("secrets", "guest-secrets.json", "unix/db passwords for the guest only")
	if err := flags.Parse(args); err != nil {
		return err
	}
	bundle, err := hivm.Compile(time.Now().UTC())
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	secrets, err := hivm.NewSecrets()
	if err != nil {
		return err
	}
	if err := hivm.WriteSecrets(*secretsOut, secrets); err != nil {
		return err
	}
	fmt.Printf("wrote %s (%d credentials) and %s\n", *out, len(bundle.Credentials), *secretsOut)
	return nil
}

func scatter(args []string) error {
	flags := flag.NewFlagSet("scatter", flag.ExitOnError)
	bundlePath := flags.String("bundle", "", "scenario bundle with artifacts")
	secretsPath := flags.String("secrets", "", "guest unix/db secrets")
	root := flags.String("root", "", "guest root filesystem")
	ingestURL := flags.String("ingest", "http://10.77.0.1:19091/event", "guest agent ingest URL")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *bundlePath == "" || *secretsPath == "" || *root == "" {
		return fmt.Errorf("-bundle, -secrets and -root are required")
	}
	bundle, err := scenario.LoadBundle(*bundlePath)
	if err != nil {
		return err
	}
	secrets, err := hivm.LoadSecrets(*secretsPath)
	if err != nil {
		return err
	}
	return hivm.Scatter(*root, bundle, secrets, *ingestURL)
}

func ingest(args []string) error {
	flags := flag.NewFlagSet("ingest", flag.ExitOnError)
	listen := flags.String("listen", "10.77.0.1:19091", "listen address")
	secretsPath := flags.String("secrets", "", "guest secrets (for the HMAC token)")
	out := flags.String("out", "guest-events.jsonl", "JSONL path")
	if err := flags.Parse(args); err != nil {
		return err
	}
	secrets, err := hivm.LoadSecrets(*secretsPath)
	if err != nil {
		return err
	}
	ing := &hivm.Ingest{Token: secrets.GuestToken, Path: *out}
	mux := http.NewServeMux()
	mux.Handle("/event", ing.Handler())
	server := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	fmt.Printf("hivm ingest on %s -> %s\n", *listen, *out)
	return server.ListenAndServe()
}
