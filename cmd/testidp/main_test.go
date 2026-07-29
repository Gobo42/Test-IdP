package main

import (
	"bytes"
	"testing"
)

func TestVersionPrintsReleaseWithoutStartingApplication(t *testing.T) {
	var stdout, stderr bytes.Buffer
	started := false

	exitCode := runCLI(
		[]string{"-version"},
		&stdout,
		&stderr,
		func(string) error {
			started = true
			return nil
		},
	)

	if exitCode != 0 {
		t.Fatalf("exit code = %d, want 0; stderr = %q", exitCode, stderr.String())
	}
	if started {
		t.Fatal("-version started the application")
	}
	if got, want := stdout.String(), "testidp 1.0.0\n"; got != want {
		t.Fatalf("stdout = %q, want %q", got, want)
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q, want empty", stderr.String())
	}
}
