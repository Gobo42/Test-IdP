package logging_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"testidp/internal/logging"
)

func TestSlowSubscriberIsClosedWithoutBlockingWriter(t *testing.T) {
	logger := openTestLogger(t)
	subscription := logger.Subscribe(logging.AuthStream, 1)
	logger.Auth(context.Background(), "first")

	done := make(chan struct{})
	go func() {
		logger.Auth(context.Background(), "second")
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("writer blocked on slow subscriber")
	}

	first, ok := <-subscription.Events()
	if !ok || !strings.Contains(first, "first") {
		t.Fatalf("first=%q ok=%v", first, ok)
	}
	if _, stillOpen := <-subscription.Events(); stillOpen {
		t.Fatal("overflowed subscription remained open")
	}
}

func TestListenReturnsTailThenReceivesLiveEventsWithoutGap(t *testing.T) {
	logger := openTestLogger(t)
	logger.Debug(context.Background(), "before")

	tail, subscription, err := logger.Listen(logging.DebugStream, 4, 10)
	if err != nil {
		t.Fatal(err)
	}
	defer subscription.Close()
	if len(tail) != 1 || !strings.Contains(tail[0], "before") {
		t.Fatalf("tail=%#v", tail)
	}

	logger.Debug(context.Background(), "after")
	select {
	case event := <-subscription.Events():
		if !strings.Contains(event, "after") {
			t.Fatalf("event=%q", event)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for live event")
	}
}

func TestUnknownStreamIsRejected(t *testing.T) {
	logger := openTestLogger(t)
	if _, _, err := logger.Listen(logging.Stream(99), 1, 10); err == nil {
		t.Fatal("unknown stream accepted")
	}
}

func TestClosedSubscriptionForUnknownStreamCanBeClosedSafely(t *testing.T) {
	logger := openTestLogger(t)
	subscription := logger.Subscribe(logging.Stream(99), 1)
	subscription.Close()
	if _, open := <-subscription.Events(); open {
		t.Fatal("unknown stream returned an open subscription")
	}
}
