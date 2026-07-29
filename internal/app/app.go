// Package app wires the Test IdP's file-backed services and HTTP lifecycle.
package app

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"

	"testidp/internal/activity"
	"testidp/internal/admin"
	"testidp/internal/certs"
	"testidp/internal/config"
	"testidp/internal/logging"
	"testidp/internal/samlidp"
	"testidp/internal/sessions"
	"testidp/internal/sps"
	"testidp/internal/storage"
	"testidp/internal/users"
	"testidp/internal/web"
)

// App is one fully wired Test IdP process.
type App struct {
	layout   storage.Layout
	config   config.Config
	logger   *logging.Logger
	handler  http.Handler
	server   *http.Server
	close    sync.Once
	closeErr error
}

// New loads file-backed state and constructs the application.
func New(configPath string) (*App, error) {
	layout := storage.NewLayout(configPath)
	logger, err := logging.Open(layout.DebugLog, layout.AuthLog)
	if err != nil {
		return nil, stderrError("open startup logs", err)
	}
	fail := func(stage string, cause error) (*App, error) {
		wrapped := fmt.Errorf("%s: %w", stage, cause)
		logger.Debug(context.Background(), "startup failed",
			logging.String("stage", stage), logging.String("error", cause.Error()))
		fmt.Fprintf(os.Stderr, "testidp: %v\n", wrapped)
		_ = logger.Close()
		return nil, wrapped
	}

	configStore, err := config.Open(configPath)
	if err != nil {
		return fail("load configuration", err)
	}
	loadedConfig := configStore.Snapshot()
	logger.Debug(context.Background(), "startup configuration loaded",
		logging.String("config_path", configPath),
		logging.String("public_base_url", loadedConfig.PublicBaseURL.String()))
	if err := layout.Ensure(); err != nil {
		return fail("initialize storage", err)
	}
	logger.Debug(context.Background(), "storage initialized",
		logging.String("data_root", layout.Root))

	certificateStore, err := certs.Open(layout, func(format string, values ...any) {
		logger.Debug(context.Background(), fmt.Sprintf(format, values...))
	})
	if err != nil {
		return fail("initialize active IdP certificate", err)
	}
	logger.Debug(context.Background(), "IdP certificate ready",
		logging.String("fingerprint", certificateStore.Active().Fingerprint))

	userStore, err := users.Open(
		layout.Users, layout.PersistentNameIDs, layout.NameIDTransaction,
		func(diagnostic users.Diagnostic) {
			logger.Debug(context.Background(), "skipping invalid user record",
				logging.String("section", diagnostic.Section),
				logging.String("entry", diagnostic.Entry),
				logging.String("reason", diagnostic.Err.Error()))
		},
	)
	if err != nil {
		return fail("load users", err)
	}
	logger.Debug(context.Background(), "users loaded",
		logging.String("count", fmt.Sprint(len(userStore.Snapshot().Users))))

	spStore, err := sps.Open(layout.SPs, func() map[string]struct{} {
		result := make(map[string]struct{})
		for _, claim := range userStore.Snapshot().ClaimOrder {
			result[claim] = struct{}{}
		}
		return result
	}, func(diagnostic sps.Diagnostic) {
		message := "skipping invalid service provider"
		if diagnostic.Warning {
			message = "service provider load warning"
		}
		logger.Debug(context.Background(), message,
			logging.String("path", diagnostic.Path),
			logging.String("entity_id", diagnostic.EntityID),
			logging.String("reason", diagnostic.Err.Error()))
	})
	if err != nil {
		return fail("load service providers", err)
	}
	logger.Debug(context.Background(), "service providers loaded",
		logging.String("count", fmt.Sprint(len(spStore.Snapshot().BySlug))),
		logging.String("diagnostics", fmt.Sprint(len(spStore.Snapshot().Disabled))))

	sessionKey, err := randomKey()
	if err != nil {
		return fail("generate session key", err)
	}
	sessionStore, err := sessions.New("testidp_session", 8*time.Hour, sessionKey)
	if err != nil {
		return fail("initialize sessions", err)
	}
	activityHub := activity.New(nil)
	csrfKey, err := randomKey()
	if err != nil {
		return fail("generate CSRF key", err)
	}
	ssoURL := endpoint(loadedConfig.PublicBaseURL, "/saml/sso")
	validator := samlidp.NewValidator(ssoURL, samlidp.NewReplayCache(nil), nil)
	publicHandler, err := web.New(web.Dependencies{
		Users: userStore, SPs: spStore, Sessions: sessionStore,
		Validator: validator, ActiveCertificate: certificateStore.Active,
		BaseURL: loadedConfig.PublicBaseURL, Logger: logger, Activity: activityHub,
		Config: configStore, CSRFKey: csrfKey,
	})
	if err != nil {
		return fail("initialize public routes", err)
	}
	adminHandler, err := admin.New(admin.Dependencies{
		Users: userStore, SPs: spStore, Certificates: certificateStore,
		BaseURL: loadedConfig.PublicBaseURL, Layout: layout,
		Logger: logger, CSRFKey: csrfKey,
		Sessions: sessionStore, Activity: activityHub, Config: configStore,
	})
	if err != nil {
		return fail("initialize admin routes", err)
	}
	root := http.NewServeMux()
	root.Handle("/admin", adminHandler)
	root.Handle("/admin/", adminHandler)
	root.Handle("/", publicHandler)
	server := &http.Server{
		Addr:              net.JoinHostPort(loadedConfig.ListenAddress, fmt.Sprint(loadedConfig.Port)),
		Handler:           root,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      45 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	logger.Debug(context.Background(), "HTTP application initialized",
		logging.String("address", server.Addr))
	return &App{
		layout: layout, config: loadedConfig, logger: logger,
		handler: root, server: server,
	}, nil
}

// Handler returns the complete public and admin HTTP handler.
func (a *App) Handler() http.Handler {
	return a.handler
}

// Layout returns the resolved persistent storage paths.
func (a *App) Layout() storage.Layout {
	return a.layout
}

// Run serves HTTP until cancellation, shutdown, or a listener error.
func (a *App) Run(ctx context.Context) error {
	runContext, cancel := context.WithCancel(ctx)
	defer cancel()
	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		select {
		case <-runContext.Done():
			shutdownContext, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer shutdownCancel()
			if err := a.server.Shutdown(shutdownContext); err != nil {
				a.logger.Debug(context.Background(), "HTTP shutdown failed",
					logging.String("error", err.Error()))
			}
		}
	}()
	err := a.server.ListenAndServe()
	cancel()
	<-shutdownDone
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Close stops the server and closes log files.
func (a *App) Close() error {
	a.close.Do(func() {
		serverErr := a.server.Close()
		loggerErr := a.logger.Close()
		a.closeErr = errors.Join(serverErr, loggerErr)
	})
	return a.closeErr
}

func randomKey() ([]byte, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return key, nil
}

func endpoint(base *url.URL, path string) string {
	copy := *base
	copy.Path = copy.Path + path
	return copy.String()
}

func stderrError(stage string, err error) error {
	wrapped := fmt.Errorf("%s: %w", stage, err)
	fmt.Fprintf(os.Stderr, "testidp: %v\n", wrapped)
	return wrapped
}
