// Command corpus-hash prints the canonical hash of a corpus directory so the
// manifest can pin it. Version and counts are validated by store.Load.
package main

import (
	"fmt"
	"os"

	"github.com/Coff0xc/agentharbor/internal/evalcorpus"
)

func main() {
	dir := "eval/corpus/v1"
	if len(os.Args) > 1 {
		dir = os.Args[1]
	}
	_, samples, err := evalcorpus.Load(dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	hash, err := evalcorpus.Hash(samples)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(hash)
}
