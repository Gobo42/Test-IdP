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
	disk, err := os.ReadFile(logger.debugPath)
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

	disk, err := os.ReadFile(logger.debugPath)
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

	for _, path := range []string{logger.debugPath, logger.authPath} {
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(body), `correlation_id="flow-123"`) {
			t.Fatalf("%s missing correlation ID: %s", path, body)
		}
	}
}

func TestListenReturnsOnlyRequestedRecentLines(t *testing.T) {
	logger := openTestLogger(t)
	for _, message := range []string{"one", "two", "three", "four"} {
		logger.Debug(context.Background(), message)
	}

	lines, subscription, err := logger.Listen(logging.DebugStream, 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer subscription.Close()
	if len(lines) != 2 || !strings.Contains(lines[0], "three") || !strings.Contains(lines[1], "four") {
		t.Fatalf("tail=%#v", lines)
	}
}

type testLogger struct {
	*logging.Logger
	debugPath string
	authPath  string
}

func openTestLogger(t *testing.T) *testLogger {
	t.Helper()
	dir := t.TempDir()
	debugPath := filepath.Join(dir, "debug.log")
	authPath := filepath.Join(dir, "auth.log")
	logger, err := logging.Open(debugPath, authPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := logger.Close(); err != nil {
			t.Error(err)
		}
	})
	return &testLogger{Logger: logger, debugPath: debugPath, authPath: authPath}
}
