package sessions_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"testidp/internal/sessions"
)

func TestCreateAndGetSession(t *testing.T) {
	store := newStore(t, bytes.Repeat([]byte{1}, 32))
	recorder := httptest.NewRecorder()
	created, err := store.Create(recorder, "alice")
	if err != nil {
		t.Fatal(err)
	}
	cookie := recorder.Result().Cookies()[0]
	if !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || cookie.Secure {
		t.Fatalf("cookie flags=%#v", cookie)
	}
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.AddCookie(cookie)
	got, ok := store.Get(request)
	if !ok || got.ID != created.ID || got.Username != "alice" {
		t.Fatalf("session=%#v ok=%v", got, ok)
	}
}

func TestDifferentProcessKeyRejectsCookie(t *testing.T) {
	first := newStore(t, bytes.Repeat([]byte{1}, 32))
	recorder := httptest.NewRecorder()
	_, _ = first.Create(recorder, "alice")
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.AddCookie(recorder.Result().Cookies()[0])

	second := newStore(t, bytes.Repeat([]byte{2}, 32))
	if _, ok := second.Get(request); ok {
		t.Fatal("new process accepted old cookie")
	}
}

func TestTamperedCookieIsRejected(t *testing.T) {
	store := newStore(t, bytes.Repeat([]byte{1}, 32))
	recorder := httptest.NewRecorder()
	_, _ = store.Create(recorder, "alice")
	cookie := recorder.Result().Cookies()[0]
	signatureStart := strings.IndexByte(cookie.Value, '.') + 1
	replacement := byte('A')
	if cookie.Value[signatureStart] == replacement {
		replacement = 'B'
	}
	cookie.Value = cookie.Value[:signatureStart] + string(replacement) +
		cookie.Value[signatureStart+1:]
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.AddCookie(cookie)
	if _, ok := store.Get(request); ok {
		t.Fatal("tampered cookie accepted")
	}
}

func TestDeleteClearsCookieAndServerSession(t *testing.T) {
	store := newStore(t, bytes.Repeat([]byte{1}, 32))
	created := httptest.NewRecorder()
	_, _ = store.Create(created, "alice")
	request := httptest.NewRequest(http.MethodPost, "/logout", nil)
	request.AddCookie(created.Result().Cookies()[0])
	deleted := httptest.NewRecorder()
	store.Delete(deleted, request)
	if _, ok := store.Get(request); ok {
		t.Fatal("deleted server session remained valid")
	}
	if deleted.Result().Cookies()[0].MaxAge != -1 {
		t.Fatalf("deletion cookie=%#v", deleted.Result().Cookies()[0])
	}
}

func TestNewRejectsShortMACKey(t *testing.T) {
	if _, err := sessions.New("testidp_session", time.Hour, []byte("short")); err == nil {
		t.Fatal("short MAC key accepted")
	}
}

func newStore(t *testing.T, key []byte) *sessions.Store {
	t.Helper()
	store, err := sessions.New("testidp_session", time.Hour, key)
	if err != nil {
		t.Fatal(err)
	}
	return store
}
