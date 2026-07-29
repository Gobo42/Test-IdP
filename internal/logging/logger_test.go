package logging_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"testidp/internal/logging"
)

func TestEventIsPersistedBeforeBroadcast(t *testing.T) {
	logger := openTestLogger(t)
	subscription := logger.Subscribe(logging.DebugStream, 1)
	defer subscription.Close()

	logger.Debug(context.Background(), "users reloaded", logging.String("count", "2"))

	line := <-subscription.Events()
	disk, err := os.ReadFile(logger.DebugPath())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(disk, []byte(line)) {
		t.Fatalf("broadcast %q before persistence; disk=%q", line, disk)
	}
}

func TestSensitiveFieldValuesAreRedacted(t *testing.T) {
	logger := openTestLogger(t)
	logger.Debug(context.Background(), "rejected form",
		logging.String("password", "secret"),
		logging.String("private_key", "key material"),
		logging.String("cookie", "session value"),
		logging.String("saml_response", "assertion XML"),
	)

	disk, err := os.ReadFile(logger.DebugPath())
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"secret", "key material", "session value", "assertion XML"} {
		if bytes.Contains(disk, []byte(secret)) {
			t.Fatalf("log contains sensitive value %q: %s", secret, disk)
		}
	}
	if got := bytes.Count(disk, []byte("[REDACTED]")); got != 4 {
		t.Fatalf("redactions=%d log=%s", got, disk)
	}
}

func TestCorrelationIDAppearsInBothLogs(t *testing.T) {
	logger := openTestLogger(t)
	ctx := logging.WithCorrelationID(context.Background(), "flow-123")
	logger.Debug(ctx, "debug event")
	logger.Auth(ctx, "auth event")

	for _, path := range []string{logger.DebugPath(), logger.AuthPath()} {
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(body), `correlation_id="flow-123"`) {
			t.Fatalf("%s missing correlation ID: %s", path, body)
		}
	}
}

func TestTailReturnsOnlyRequestedRecentLines(t *testing.T) {
	logger := openTestLogger(t)
	for _, message := range []string{"one", "two", "three", "four"} {
		logger.Debug(context.Background(), message)
	}

	lines, err := logger.Tail(logging.DebugStream, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 2 || !strings.Contains(lines[0], "three") || !strings.Contains(lines[1], "four") {
		t.Fatalf("tail=%#v", lines)
	}
}

func openTestLogger(t *testing.T) *logging.Logger {
	t.Helper()
	dir := t.TempDir()
	logger, err := logging.Open(
		filepath.Join(dir, "debug.log"),
		filepath.Join(dir, "auth.log"),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := logger.Close(); err != nil {
			t.Error(err)
		}
	})
	return logger
}
