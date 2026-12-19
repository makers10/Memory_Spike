// Command memguard-agent is the lightweight host collection agent entrypoint.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/memory-spike/memguard/internal/app"
	"github.com/memory-spike/memguard/platform"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := app.Run(
		ctx,
		os.Args[1:],
		platform.NewPlatformCollector(),
		platform.NewSelfProcessProbe(),
		os.Stdout,
		os.Stderr,
		"memguard-agent",
	); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintf(os.Stderr, "memguard-agent error: %v\n", err)
		os.Exit(1)
	}
}
