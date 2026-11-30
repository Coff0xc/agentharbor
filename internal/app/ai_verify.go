package app

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/Coff0xc/agentharbor/internal/decoyjournal"
)

func runAIVerify(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("ai-verify", flag.ContinueOnError)
	flags.SetOutput(stderr)
	database := flags.String("database", "", "existing journal or consistent backup path")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *database == "" || flags.NArg() != 0 {
		return errors.New("ai-verify requires --database and no positional arguments")
	}
	journal, err := decoyjournal.ReadOnly(*database, os.Getenv("TRAP_AIDECOY_EVIDENCE_KEY"))
	if err != nil {
		return err
	}
	defer journal.Close()
	count, err := journal.Verify(ctx)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "AI journal verified: %d retained events. An external checkpoint is required to detect deletion or database rollback.\n", count)
	return err
}
