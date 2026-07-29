package activity_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"testidp/internal/activity"
)

func TestFreshHubSnapshotJSONContainsEmptyEventsArray(t *testing.T) {
	encoded, err := json.Marshal(activity.New(nil).Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"events":[]`) {
		t.Fatalf("snapshot JSON must contain an empty events array: %s", encoded)
	}
}

func TestAuthnRequestSignatureCountersDoNotConsumeActivityRows(t *testing.T) {
	hub := activity.New(nil)
	for _, status := range []string{"valid", "invalid", "unsigned"} {
		hub.Record(activity.Event{
			Kind:   activity.AuthnRequestSignatureAssessed,
			Detail: status,
		})
	}

	snapshot := hub.Snapshot()
	if snapshot.Counters.ValidRequestSignatures != 1 ||
		snapshot.Counters.InvalidRequestSignatures != 1 ||
		snapshot.Counters.UnsignedRequests != 1 {
		t.Fatalf("signature counters=%#v", snapshot.Counters)
	}
	if len(snapshot.Events) != 0 {
		t.Fatalf("signature assessments consumed activity rows: %#v", snapshot.Events)
	}
}

func TestHubRecordsCountersUniqueValuesAndTenVisibleEvents(t *testing.T) {
	now := time.Date(2026, time.July, 27, 12, 0, 0, 0, time.UTC)
	hub := activity.New(func() time.Time {
		now = now.Add(time.Second)
		return now
	})
	hub.Record(activity.Event{Kind: activity.LoginSucceeded, Username: "alice", Summary: "alice signed in"})
	hub.Record(activity.Event{Kind: activity.LoginSucceeded, Username: "alice", Summary: "alice signed in"})
	hub.Record(activity.Event{Kind: activity.LoginFailed, Username: "missing", Summary: "login failed"})
	hub.Record(activity.Event{Kind: activity.SPRequestReceived})
	hub.Record(activity.Event{
		Kind: activity.SPValidated, SPName: "Example SP",
		SPEntityID: "https://sp.example/metadata", Summary: "Example SP requested authentication",
	})
	hub.Record(activity.Event{
		Kind: activity.SPValidated, SPName: "Example SP",
		SPEntityID: "https://sp.example/metadata", Summary: "Example SP requested authentication",
	})
	hub.Record(activity.Event{Kind: activity.SessionReused, Username: "alice", Summary: "session reused"})
	hub.Record(activity.Event{Kind: activity.SAMLHandoff, Username: "alice", SPName: "Example SP", Summary: "response prepared"})
	hub.Record(activity.Event{Kind: activity.SAMLFailed, Detail: "unknown issuer", Summary: "SAML failed"})

	snapshot := hub.Snapshot()
	if snapshot.Counters.SuccessfulLogins != 2 ||
		snapshot.Counters.FailedLogins != 1 ||
		snapshot.Counters.SPRequestsReceived != 1 ||
		snapshot.Counters.SPRequestsValidated != 2 ||
		snapshot.Counters.SessionReuses != 1 ||
		snapshot.Counters.SAMLHandoffs != 1 ||
		snapshot.Counters.SAMLFailures != 1 {
		t.Fatalf("counters=%#v", snapshot.Counters)
	}
	if snapshot.UniqueUsers != 1 || snapshot.UniqueSPs != 1 {
		t.Fatalf("unique users=%d SPs=%d", snapshot.UniqueUsers, snapshot.UniqueSPs)
	}
	if len(snapshot.Events) != 8 || snapshot.Events[0].Kind != activity.SAMLFailed {
		t.Fatalf("events=%#v", snapshot.Events)
	}

	for index := 0; index < 12; index++ {
		hub.Record(activity.Event{
			Kind: activity.LoginFailed, Username: fmt.Sprint(index), Summary: fmt.Sprint(index),
		})
	}
	snapshot = hub.Snapshot()
	if len(snapshot.Events) != 10 || snapshot.Events[0].Summary != "11" ||
		snapshot.Events[9].Summary != "2" {
		t.Fatalf("ring=%#v", snapshot.Events)
	}
}

func TestSnapshotIsImmutableAndNotificationsCoalesce(t *testing.T) {
	hub := activity.New(nil)
	subscription := hub.Subscribe()
	defer subscription.Close()
	for index := 0; index < 100; index++ {
		hub.Record(activity.Event{Kind: activity.LoginFailed, Summary: "failed"})
	}
	select {
	case <-subscription.Events():
	default:
		t.Fatal("change notification missing")
	}
	select {
	case <-subscription.Events():
		t.Fatal("notifications did not coalesce")
	default:
	}
	first := hub.Snapshot()
	first.Events[0].Summary = "changed"
	if hub.Snapshot().Events[0].Summary == "changed" {
		t.Fatal("snapshot aliases hub memory")
	}
}

func TestHubSanitizesRetainedEventFields(t *testing.T) {
	hub := activity.New(nil)
	hub.Record(activity.Event{
		Kind:       activity.SAMLFailed,
		Username:   "  élise\r\nadmin  ",
		SPName:     "Example\x00 Service",
		SPEntityID: " https://sp.example/メタデータ?name=élise ",
		Detail:     "unknown\x7f issuer",
		Summary:    " response\nfailed ",
	})

	events := hub.Snapshot().Events
	if len(events) != 1 {
		t.Fatalf("events=%#v", events)
	}
	event := events[0]
	if event.Username != "élise admin" {
		t.Fatalf("username=%q", event.Username)
	}
	if event.SPName != "Example Service" {
		t.Fatalf("SPName=%q", event.SPName)
	}
	if event.SPEntityID != "https://sp.example/メタデータ?name=élise" {
		t.Fatalf("SPEntityID=%q", event.SPEntityID)
	}
	if event.Detail != "unknown issuer" {
		t.Fatalf("detail=%q", event.Detail)
	}
	if event.Summary != "response failed" {
		t.Fatalf("summary=%q", event.Summary)
	}
}

func TestHubBoundsRetainedEventFieldsByRune(t *testing.T) {
	hub := activity.New(nil)
	hub.Record(activity.Event{
		Kind:       activity.SAMLFailed,
		Username:   strings.Repeat("界", 300),
		SPName:     strings.Repeat("例", 300),
		SPEntityID: strings.Repeat("実", 300),
		Detail:     strings.Repeat("詳", 300),
		Summary:    strings.Repeat("要", 300),
	})

	event := hub.Snapshot().Events[0]
	for name, value := range map[string]string{
		"username": event.Username, "SP name": event.SPName,
		"SP entity ID": event.SPEntityID, "detail": event.Detail,
		"summary": event.Summary,
	} {
		if !utf8.ValidString(value) {
			t.Errorf("%s is not valid UTF-8: %q", name, value)
		}
		if runes := utf8.RuneCountInString(value); runes > 256 {
			t.Errorf("%s has %d runes, want at most 256", name, runes)
		}
	}
}

func TestHubBoundsFeedCopiesWithoutCollapsingUniqueIdentities(t *testing.T) {
	hub := activity.New(nil)
	prefix := strings.Repeat("界", 300)
	for _, suffix := range []string{"-one", "-two"} {
		hub.Record(activity.Event{
			Kind: activity.LoginSucceeded, Username: prefix + suffix, Summary: "signed in",
		})
		hub.Record(activity.Event{
			Kind: activity.SPValidated, SPEntityID: prefix + suffix, Summary: "validated",
		})
	}

	snapshot := hub.Snapshot()
	if snapshot.UniqueUsers != 2 || snapshot.UniqueSPs != 2 {
		t.Fatalf("long canonical identities collapsed: users=%d SPs=%d",
			snapshot.UniqueUsers, snapshot.UniqueSPs)
	}
	for _, event := range snapshot.Events {
		if utf8.RuneCountInString(event.Username) > 256 ||
			utf8.RuneCountInString(event.SPEntityID) > 256 {
			t.Fatalf("feed identity copy is not bounded: %#v", event)
		}
		if !utf8.ValidString(event.Username) || !utf8.ValidString(event.SPEntityID) {
			t.Fatalf("feed identity copy is not valid UTF-8: %#v", event)
		}
	}
}

func TestHubSupportsConcurrentRecordAndSnapshot(t *testing.T) {
	hub := activity.New(nil)
	var group sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for index := 0; index < 100; index++ {
				hub.Record(activity.Event{Kind: activity.LoginSucceeded, Username: "alice", Summary: "ok"})
				_ = hub.Snapshot()
			}
		}()
	}
	group.Wait()
	if got := hub.Snapshot().Counters.SuccessfulLogins; got != 800 {
		t.Fatalf("successful logins=%d", got)
	}
}
