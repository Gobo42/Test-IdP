package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"testidp/internal/app"
)

const applicationVersion = "1.0.0"

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdout, os.Stderr, serve))
}

func runCLI(
	args []string,
	stdout io.Writer,
	stderr io.Writer,
	start func(string) error,
) int {
	flags := flag.NewFlagSet("testidp", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "config.toml", "path to configuration file")
	showVersion := flags.Bool("version", false, "print version and exit")
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if *showVersion {
		fmt.Fprintf(stdout, "testidp %s\n", applicationVersion)
		return 0
	}
	if err := start(*configPath); err != nil {
		fmt.Fprintf(stderr, "testidp: %v\n", err)
		return 1
	}
	return 0
}

func serve(configPath string) error {
	application, err := app.New(configPath)
	if err != nil {
		return err
	}
	defer application.Close()

	ctx, cancel := signal.NotifyContext(
		context.Background(), os.Interrupt, syscall.SIGTERM,
	)
	defer cancel()
	return application.Run(ctx)
}
