package logging

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Stream identifies one of the two fixed application logs.
type Stream uint8

const (
	DebugStream Stream = iota + 1
	AuthStream
)

const (
	maxFieldValueBytes = 4096
	maxTailBytes       = 4 << 20
)

var sensitiveFields = map[string]struct{}{
	"password":       {},
	"private_key":    {},
	"cookie":         {},
	"session_cookie": {},
	"saml_request":   {},
	"saml_response":  {},
}

// Field is one structured log field.
type Field struct {
	Key   string
	Value string
}

// String creates a structured string field.
func String(key, value string) Field {
	return Field{Key: key, Value: value}
}

type correlationIDKey struct{}

// WithCorrelationID adds a SAML flow correlation ID to a context.
func WithCorrelationID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, correlationIDKey{}, id)
}

// CorrelationID returns the flow correlation ID, if present.
func CorrelationID(ctx context.Context) string {
	value, _ := ctx.Value(correlationIDKey{}).(string)
	return value
}

// Logger appends to debug/auth files before publishing live events.
type Logger struct {
	mu        sync.Mutex
	debugPath string
	authPath  string
	debugFile *os.File
	authFile  *os.File
	hub       *hub
	closed    bool
}

// Open opens both required persistent logs.
func Open(debugPath, authPath string) (*Logger, error) {
	for _, path := range []string{debugPath, authPath} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, fmt.Errorf("create log directory: %w", err)
		}
	}
	debugFile, err := os.OpenFile(debugPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open debug log: %w", err)
	}
	authFile, err := os.OpenFile(authPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		_ = debugFile.Close()
		return nil, fmt.Errorf("open auth log: %w", err)
	}
	return &Logger{
		debugPath: debugPath,
		authPath:  authPath,
		debugFile: debugFile,
		authFile:  authFile,
		hub:       newHub(),
	}, nil
}

// Debug appends one debug event.
func (l *Logger) Debug(ctx context.Context, message string, fields ...Field) {
	l.write(ctx, DebugStream, message, fields...)
}

// Auth appends one SAML authentication event.
func (l *Logger) Auth(ctx context.Context, message string, fields ...Field) {
	l.write(ctx, AuthStream, message, fields...)
}

// DebugPath returns the fixed debug log path.
func (l *Logger) DebugPath() string {
	return l.debugPath
}

// AuthPath returns the fixed authentication log path.
func (l *Logger) AuthPath() string {
	return l.authPath
}

// Subscribe creates a bounded live subscription.
func (l *Logger) Subscribe(stream Stream, capacity int) *Subscription {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !validStream(stream) || l.closed {
		channel := make(chan string)
		close(channel)
		return &Subscription{events: channel}
	}
	return l.hub.subscribe(stream, capacity)
}

// Tail returns at most maxLines recent persisted lines.
func (l *Logger) Tail(stream Stream, maxLines int) ([]string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.tailLocked(stream, maxLines)
}

// Listen atomically captures a persisted tail and begins live delivery.
func (l *Logger) Listen(stream Stream, capacity, maxLines int) ([]string, *Subscription, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	tail, err := l.tailLocked(stream, maxLines)
	if err != nil {
		return nil, nil, err
	}
	return tail, l.hub.subscribe(stream, capacity), nil
}

// Close flushes files and closes every subscription.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	l.hub.close()
	debugErr := l.debugFile.Close()
	authErr := l.authFile.Close()
	if debugErr != nil {
		return debugErr
	}
	return authErr
}

func (l *Logger) write(ctx context.Context, stream Stream, message string, fields ...Field) {
	line := formatLine(time.Now().UTC(), stream, CorrelationID(ctx), message, fields)

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		fmt.Fprintln(os.Stderr, "testidp logging failure: logger is closed")
		return
	}
	file, err := l.file(stream)
	if err == nil {
		_, err = io.WriteString(file, line+"\n")
	}
	if err == nil {
		err = file.Sync()
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "testidp logging failure: %v\n", err)
		return
	}
	l.hub.publish(stream, line)
}

func (l *Logger) tailLocked(stream Stream, maxLines int) ([]string, error) {
	if !validStream(stream) {
		return nil, fmt.Errorf("unknown log stream %d", stream)
	}
	if maxLines <= 0 {
		return nil, nil
	}
	path := l.debugPath
	if stream == AuthStream {
		path = l.authPath
	}
	return readTail(path, maxLines)
}

func (l *Logger) file(stream Stream) (*os.File, error) {
	switch stream {
	case DebugStream:
		return l.debugFile, nil
	case AuthStream:
		return l.authFile, nil
	default:
		return nil, fmt.Errorf("unknown log stream %d", stream)
	}
}

func validStream(stream Stream) bool {
	return stream == DebugStream || stream == AuthStream
}

func formatLine(at time.Time, stream Stream, correlationID, message string, fields []Field) string {
	streamName := "debug"
	if stream == AuthStream {
		streamName = "auth"
	}
	var builder strings.Builder
	fmt.Fprintf(&builder, "timestamp=%s stream=%s", at.Format(time.RFC3339Nano), streamName)
	if correlationID != "" {
		fmt.Fprintf(&builder, " correlation_id=%s", strconv.Quote(correlationID))
	}
	fmt.Fprintf(&builder, " message=%s", strconv.Quote(message))
	for _, field := range fields {
		key := strings.TrimSpace(field.Key)
		if key == "" {
			continue
		}
		value := field.Value
		if _, sensitive := sensitiveFields[strings.ToLower(key)]; sensitive {
			value = "[REDACTED]"
		}
		if len(value) > maxFieldValueBytes {
			value = value[:maxFieldValueBytes] + "…"
		}
		fmt.Fprintf(&builder, " %s=%s", safeKey(key), strconv.Quote(value))
	}
	return builder.String()
}

func safeKey(key string) string {
	var builder strings.Builder
	for _, character := range key {
		if character >= 'a' && character <= 'z' ||
			character >= 'A' && character <= 'Z' ||
			character >= '0' && character <= '9' ||
			character == '_' || character == '-' {
			builder.WriteRune(character)
		} else {
			builder.WriteByte('_')
		}
	}
	return builder.String()
}

func readTail(path string, maxLines int) ([]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}

	position := info.Size()
	buffer := make([]byte, 0)
	for position > 0 && bytes.Count(buffer, []byte{'\n'}) <= maxLines && len(buffer) < maxTailBytes {
		size := int64(4096)
		if position < size {
			size = position
		}
		position -= size
		chunk := make([]byte, size)
		if _, err := file.ReadAt(chunk, position); err != nil && err != io.EOF {
			return nil, err
		}
		buffer = append(chunk, buffer...)
	}
	buffer = bytes.TrimSuffix(buffer, []byte{'\n'})
	if len(buffer) == 0 {
		return nil, nil
	}
	lines := strings.Split(string(buffer), "\n")
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	return lines, nil
}
