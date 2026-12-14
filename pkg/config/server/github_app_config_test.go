// SPDX-FileCopyrightText: Copyright 2026 The Minder Authors
// SPDX-License-Identifier: Apache-2.0

package server_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"

	"github.com/mindersec/minder/pkg/config"
	serverconfig "github.com/mindersec/minder/pkg/config/server"
)

const exampleServerConfig = "../../../config/server-config.yaml.example"

// loadServerConfig loads a config file through the global viper instance, the
// same way the minder-server initConfig and serve commands do: struct defaults
// first, then the config file, then config.ReadConfigFromViper. These tests
// touch the global viper, so they must not run in parallel.
func loadServerConfig(t *testing.T, path string) *serverconfig.Config {
	t.Helper()

	viper.Reset()
	t.Cleanup(viper.Reset)

	serverconfig.SetViperDefaults(viper.GetViper())
	viper.SetConfigFile(path)
	viper.SetConfigType("yaml")
	require.NoError(t, viper.ReadInConfig(), "reading %s", path)

	cfg, err := config.ReadConfigFromViper[serverconfig.Config](viper.GetViper())
	require.NoError(t, err)
	require.NotNil(t, cfg.Provider.GitHubApp)
	return cfg
}

func writeConfig(t *testing.T, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "server-config.yaml")
	require.NoError(t, os.WriteFile(path, []byte(contents), 0o600))
	return path
}

//nolint:paralleltest // Uses the global viper instance
func TestExampleConfigGitHubAppOAuthValues(t *testing.T) {
	cfg := loadServerConfig(t, exampleServerConfig)

	ghApp := cfg.Provider.GitHubApp
	require.Equal(t, "client-id", ghApp.ClientID)
	require.Equal(t, "client-secret", ghApp.ClientSecret)
	require.Equal(t, "http://localhost:8080/api/v1/auth/callback/github-app/app", ghApp.RedirectURI)
	require.Equal(t, "app-name", ghApp.AppName)
	require.Equal(t, int64(1234), ghApp.AppID)
	require.Equal(t, int64(1234), ghApp.UserID)
	require.Equal(t, ".secrets/github-app.pem", ghApp.PrivateKey)

	// The example must not need the legacy top-level github-app section.
	require.False(t, viper.IsSet("github-app"), "example should not set the top-level github-app section")
}

//nolint:paralleltest // Uses the global viper instance
func TestExampleConfigGitHubAppSurvivesFallback(t *testing.T) {
	cfg := loadServerConfig(t, exampleServerConfig)
	want := cfg.Provider.GitHubApp.OAuthClientConfig

	// This is what internal/service does at startup. With no top-level
	// github-app keys set, the provider-level values must be left alone.
	serverconfig.FallbackOAuthClientConfigValues("github-app", &cfg.Provider.GitHubApp.OAuthClientConfig)

	require.Equal(t, want, cfg.Provider.GitHubApp.OAuthClientConfig)
	clientID, err := cfg.Provider.GitHubApp.GetClientID()
	require.NoError(t, err)
	require.Equal(t, "client-id", clientID)
	clientSecret, err := cfg.Provider.GitHubApp.GetClientSecret()
	require.NoError(t, err)
	require.Equal(t, "client-secret", clientSecret)
}

// TestLegacyTopLevelGitHubAppOnly checks that an older config, with the client
// settings only in the top-level github-app section, still works.
//
//nolint:paralleltest // Uses the global viper instance
func TestLegacyTopLevelGitHubAppOnly(t *testing.T) {
	path := writeConfig(t, `---
github-app:
  client_id: "legacy-client-id"
  client_secret: "legacy-client-secret"
  redirect_uri: "http://legacy.example.com/callback"
provider:
  github-app:
    app_name: "app-name"
    app_id: 1234
    user_id: 1234
    private_key: ".secrets/github-app.pem"
`)
	cfg := loadServerConfig(t, path)
	ghApp := cfg.Provider.GitHubApp
	require.Empty(t, ghApp.ClientID)

	serverconfig.FallbackOAuthClientConfigValues("github-app", &ghApp.OAuthClientConfig)

	require.Equal(t, "legacy-client-id", ghApp.ClientID)
	require.Equal(t, "legacy-client-secret", ghApp.ClientSecret)
	require.Equal(t, "http://legacy.example.com/callback", ghApp.RedirectURI)
	require.Equal(t, int64(1234), ghApp.AppID)
}

// TestLegacyTopLevelGitHubAppOverridesProvider documents the current
// precedence: a non-empty top-level github-app value (for example from an older
// config file, or the MINDER_GITHUB_APP_CLIENT_*_FILE variables set by the Helm
// chart) replaces the provider.github-app value, one field at a time. If this
// precedence changes, change this test deliberately.
//
//nolint:paralleltest // Uses the global viper instance
func TestLegacyTopLevelGitHubAppOverridesProvider(t *testing.T) {
	path := writeConfig(t, `---
github-app:
  client_id: "legacy-client-id"
  client_secret: "legacy-client-secret"
  redirect_uri: "http://legacy.example.com/callback"
provider:
  github-app:
    client_id: "provider-client-id"
    client_secret: "provider-client-secret"
    redirect_uri: "http://provider.example.com/callback"
    app_name: "provider-app-name"
`)
	cfg := loadServerConfig(t, path)

	ghApp := cfg.Provider.GitHubApp
	require.Equal(t, "provider-client-id", ghApp.ClientID)
	require.Equal(t, "provider-client-secret", ghApp.ClientSecret)
	require.Equal(t, "http://provider.example.com/callback", ghApp.RedirectURI)

	serverconfig.FallbackOAuthClientConfigValues("github-app", &ghApp.OAuthClientConfig)

	require.Equal(t, "legacy-client-id", ghApp.ClientID)
	require.Equal(t, "legacy-client-secret", ghApp.ClientSecret)
	require.Equal(t, "http://legacy.example.com/callback", ghApp.RedirectURI)
	// Settings that have no top-level equivalent are untouched.
	require.Equal(t, "provider-app-name", ghApp.AppName)
}

//nolint:paralleltest // Uses the global viper instance
func TestLegacyTopLevelGitHubAppOverridesPerField(t *testing.T) {
	path := writeConfig(t, `---
github-app:
  client_id_file: "/legacy/client_id"
provider:
  github-app:
    client_id: "provider-client-id"
    client_secret: "provider-client-secret"
    redirect_uri: "http://provider.example.com/callback"
`)
	cfg := loadServerConfig(t, path)
	ghApp := cfg.Provider.GitHubApp

	serverconfig.FallbackOAuthClientConfigValues("github-app", &ghApp.OAuthClientConfig)

	require.Equal(t, "/legacy/client_id", ghApp.ClientIDFile)
	require.Equal(t, "provider-client-id", ghApp.ClientID)
	require.Equal(t, "provider-client-secret", ghApp.ClientSecret)
	require.Equal(t, "http://provider.example.com/callback", ghApp.RedirectURI)
}

//nolint:paralleltest // Uses the global viper instance
func TestGitHubAppConfigDoesNotLeakBetweenCases(t *testing.T) {
	// A previous test set top-level github-app keys; a fresh load must not
	// see them.
	legacy := writeConfig(t, `---
github-app:
  client_id: "legacy-client-id"
`)
	loadServerConfig(t, legacy)
	require.Equal(t, "legacy-client-id", viper.GetString("github-app.client_id"))

	cfg := loadServerConfig(t, exampleServerConfig)
	require.Empty(t, viper.GetString("github-app.client_id"))

	serverconfig.FallbackOAuthClientConfigValues("github-app", &cfg.Provider.GitHubApp.OAuthClientConfig)
	require.Equal(t, "client-id", cfg.Provider.GitHubApp.ClientID)
}
