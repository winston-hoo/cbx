// Command cbx encrypts and decrypts files using the CBX1 format.
package main

import (
	"context"
	"os"
	"os/signal"

	"cbx/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(cli.Main(os.Args[1:], ctx))
}
