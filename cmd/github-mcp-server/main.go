package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/github/github-mcp-server/internal/ghmcp"
	"github.com/github/github-mcp-server/pkg/auth"
	"github.com/github/github-mcp-server/pkg/github"
	"github.com/github/github-mcp-server/pkg/tokenmanager"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

// These variables are set by the build process using ldflags.
var version = "version"
var commit = "commit"
var date = "date"

var (
	rootCmd = &cobra.Command{
		Use:     "server",
		Short:   "GitHub MCP Server",
		Long:    `A GitHub MCP server that handles various tools and resources.`,
		Version: fmt.Sprintf("Version: %s\nCommit: %s\nBuild Date: %s", version, commit, date),
	}

	stdioCmd = &cobra.Command{
		Use:   "stdio",
		Short: "Start stdio server",
		Long:  `Start a server that communicates via standard input/output streams using JSON-RPC messages.`,
		RunE: func(_ *cobra.Command, _ []string) error {
			// Determine authentication method
			pat := viper.GetString("personal_access_token")
			useOAuth := viper.GetBool("oauth")

			var finalToken string
			var tokenManager *tokenmanager.Manager

			if pat != "" {
				// Backward compatibility: PAT takes precedence if set
				finalToken = pat
			} else if useOAuth {
				// OAuth authentication flow
				clientID := viper.GetString("oauth_client_id")
				if clientID == "" {
					clientID = auth.DefaultClientID
					if clientID == "" {
						return errors.New("OAuth client ID not configured. Please set GITHUB_OAUTH_CLIENT_ID or use --oauth-client-id flag. See .env.example for setup instructions.")
					}
				}
				clientSecret := viper.GetString("oauth_client_secret")
				if clientSecret == "" {
					clientSecret = auth.DefaultClientSecret
					if clientSecret == "" {
						return errors.New("OAuth client secret not configured. Please set GITHUB_OAUTH_CLIENT_SECRET or use --oauth-client-secret flag. See .env.example for setup instructions.")
					}
				}
				tokenPath := viper.GetString("oauth_token_path")
				if tokenPath == "" {
					tokenPath = auth.GetDefaultTokenPath()
				}

				// Initialize token storage
				storage, err := auth.NewTokenStorage(tokenPath)
				if err != nil {
					return fmt.Errorf("failed to init token storage: %w", err)
				}

				host := viper.GetString("host")
				if host == "" {
					host = "github.com"
				}

				// Load existing token
				var token *auth.Token
				if !viper.GetBool("reauth") {
					token, err = storage.Load(host)
					if err != nil {
						fmt.Fprintf(os.Stderr, "Warning: failed to load token: %v\n", err)
					}
				}

				// If no token or invalid, start OAuth flow
				if token == nil || !token.IsValid() {
					fmt.Fprintf(os.Stderr, "Starting OAuth authentication...\n")

					// Calculate required scopes
					var enabledToolsets []string
					if viper.IsSet("toolsets") {
						if err := viper.UnmarshalKey("toolsets", &enabledToolsets); err != nil {
							return fmt.Errorf("failed to unmarshal toolsets: %w", err)
						}
					}

					scopes := auth.GetRequiredScopes(enabledToolsets)

					oauthConfig := &auth.OAuthConfig{
						ClientID:     clientID,
						ClientSecret: clientSecret,
						Scopes:       scopes,
						RedirectURL:  fmt.Sprintf("http://localhost:%d/callback", viper.GetInt("oauth_callback_port")),
						AuthURL:      getAuthURL(host),
						TokenURL:     getTokenURL(host),
					}

					flow := auth.NewOAuthFlow(oauthConfig)
					token, err = flow.StartFlow(context.Background(), viper.GetInt("oauth_callback_port"))
					if err != nil {
						return fmt.Errorf("OAuth authentication failed: %w", err)
					}

					if err := storage.Save(host, token); err != nil {
						fmt.Fprintf(os.Stderr, "Warning: failed to save token: %v\n", err)
					}

					fmt.Fprintf(os.Stderr, "✓ Authentication successful!\n")
				}

				// Create token manager
				tokenManager = tokenmanager.NewManager(storage, &auth.OAuthConfig{
					ClientID:     clientID,
					ClientSecret: clientSecret,
					AuthURL:      getAuthURL(host),
					TokenURL:     getTokenURL(host),
				}, host, token)

				// Get valid token (refresh if necessary)
				finalToken, err = tokenManager.GetValidToken(context.Background())
				if err != nil {
					return fmt.Errorf("failed to get valid token: %w", err)
				}
			} else {
				return errors.New("no authentication configured: set GITHUB_PERSONAL_ACCESS_TOKEN or use --oauth")
			}

			// Parse toolsets, tools, and features
			// If you're wondering why we're not using viper.GetStringSlice("toolsets"),
			// it's because viper doesn't handle comma-separated values correctly for env
			// vars when using GetStringSlice.
			// https://github.com/spf13/viper/issues/380
			//
			// Additionally, viper.UnmarshalKey returns an empty slice even when the flag
			// is not set, but we need nil to indicate "use defaults". So we check IsSet first.
			var enabledToolsets []string
			if viper.IsSet("toolsets") {
				if err := viper.UnmarshalKey("toolsets", &enabledToolsets); err != nil {
					return fmt.Errorf("failed to unmarshal toolsets: %w", err)
				}
			}

			var enabledTools []string
			if viper.IsSet("tools") {
				if err := viper.UnmarshalKey("tools", &enabledTools); err != nil {
					return fmt.Errorf("failed to unmarshal tools: %w", err)
				}
			}

			var enabledFeatures []string
			if viper.IsSet("features") {
				if err := viper.UnmarshalKey("features", &enabledFeatures); err != nil {
					return fmt.Errorf("failed to unmarshal features: %w", err)
				}
			}

			ttl := viper.GetDuration("repo-access-cache-ttl")
			stdioServerConfig := ghmcp.StdioServerConfig{
				Version:              version,
				Host:                 viper.GetString("host"),
				Token:                finalToken,
				TokenManager:         tokenManager,
				EnabledToolsets:      enabledToolsets,
				EnabledTools:         enabledTools,
				EnabledFeatures:      enabledFeatures,
				DynamicToolsets:      viper.GetBool("dynamic_toolsets"),
				ReadOnly:             viper.GetBool("read-only"),
				ExportTranslations:   viper.GetBool("export-translations"),
				EnableCommandLogging: viper.GetBool("enable-command-logging"),
				LogFilePath:          viper.GetString("log-file"),
				ContentWindowSize:    viper.GetInt("content-window-size"),
				LockdownMode:         viper.GetBool("lockdown-mode"),
				InsidersMode:         viper.GetBool("insiders"),
				RepoAccessCacheTTL:   &ttl,
			}
			return ghmcp.RunStdioServer(stdioServerConfig)
		},
	}
)

func init() {
	cobra.OnInitialize(initConfig)
	rootCmd.SetGlobalNormalizationFunc(wordSepNormalizeFunc)

	rootCmd.SetVersionTemplate("{{.Short}}\n{{.Version}}\n")

	// Add global flags that will be shared by all commands
	rootCmd.PersistentFlags().StringSlice("toolsets", nil, github.GenerateToolsetsHelp())
	rootCmd.PersistentFlags().StringSlice("tools", nil, "Comma-separated list of specific tools to enable")
	rootCmd.PersistentFlags().StringSlice("features", nil, "Comma-separated list of feature flags to enable")
	rootCmd.PersistentFlags().Bool("dynamic-toolsets", false, "Enable dynamic toolsets")
	rootCmd.PersistentFlags().Bool("read-only", false, "Restrict the server to read-only operations")
	rootCmd.PersistentFlags().String("log-file", "", "Path to log file")
	rootCmd.PersistentFlags().Bool("enable-command-logging", false, "When enabled, the server will log all command requests and responses to the log file")
	rootCmd.PersistentFlags().Bool("export-translations", false, "Save translations to a JSON file")
	rootCmd.PersistentFlags().String("gh-host", "", "Specify the GitHub hostname (for GitHub Enterprise etc.)")
	rootCmd.PersistentFlags().Int("content-window-size", 5000, "Specify the content window size")
	rootCmd.PersistentFlags().Bool("lockdown-mode", false, "Enable lockdown mode")
	rootCmd.PersistentFlags().Bool("insiders", false, "Enable insiders features")
	rootCmd.PersistentFlags().Duration("repo-access-cache-ttl", 5*time.Minute, "Override the repo access cache TTL (e.g. 1m, 0s to disable)")

	// OAuth authentication flags
	rootCmd.PersistentFlags().Bool("oauth", false, "Use OAuth authentication instead of PAT")
	rootCmd.PersistentFlags().String("oauth-client-id", "", "OAuth App client ID (uses default if empty)")
	rootCmd.PersistentFlags().String("oauth-client-secret", "", "OAuth App client secret (uses default if empty)")
	rootCmd.PersistentFlags().String("oauth-token-path", "", "Path to OAuth token storage")
	rootCmd.PersistentFlags().Int("oauth-callback-port", 8080, "Local port for OAuth callback")
	rootCmd.PersistentFlags().Bool("reauth", false, "Force re-authentication (use with --oauth)")

	// Bind flag to viper
	_ = viper.BindPFlag("toolsets", rootCmd.PersistentFlags().Lookup("toolsets"))
	_ = viper.BindPFlag("tools", rootCmd.PersistentFlags().Lookup("tools"))
	_ = viper.BindPFlag("features", rootCmd.PersistentFlags().Lookup("features"))
	_ = viper.BindPFlag("dynamic_toolsets", rootCmd.PersistentFlags().Lookup("dynamic-toolsets"))
	_ = viper.BindPFlag("read-only", rootCmd.PersistentFlags().Lookup("read-only"))
	_ = viper.BindPFlag("log-file", rootCmd.PersistentFlags().Lookup("log-file"))
	_ = viper.BindPFlag("enable-command-logging", rootCmd.PersistentFlags().Lookup("enable-command-logging"))
	_ = viper.BindPFlag("export-translations", rootCmd.PersistentFlags().Lookup("export-translations"))
	_ = viper.BindPFlag("host", rootCmd.PersistentFlags().Lookup("gh-host"))
	_ = viper.BindPFlag("content-window-size", rootCmd.PersistentFlags().Lookup("content-window-size"))
	_ = viper.BindPFlag("lockdown-mode", rootCmd.PersistentFlags().Lookup("lockdown-mode"))
	_ = viper.BindPFlag("insiders", rootCmd.PersistentFlags().Lookup("insiders"))
	_ = viper.BindPFlag("repo-access-cache-ttl", rootCmd.PersistentFlags().Lookup("repo-access-cache-ttl"))
	_ = viper.BindPFlag("oauth", rootCmd.PersistentFlags().Lookup("oauth"))
	_ = viper.BindPFlag("oauth_client_id", rootCmd.PersistentFlags().Lookup("oauth-client-id"))
	_ = viper.BindPFlag("oauth_client_secret", rootCmd.PersistentFlags().Lookup("oauth-client-secret"))
	_ = viper.BindPFlag("oauth_token_path", rootCmd.PersistentFlags().Lookup("oauth-token-path"))
	_ = viper.BindPFlag("oauth_callback_port", rootCmd.PersistentFlags().Lookup("oauth-callback-port"))
	_ = viper.BindPFlag("reauth", rootCmd.PersistentFlags().Lookup("reauth"))

	// Add subcommands
	rootCmd.AddCommand(stdioCmd)
}

func initConfig() {
	// Initialize Viper configuration
	viper.SetEnvPrefix("github")
	viper.SetEnvKeyReplacer(strings.NewReplacer("-", "_"))
	viper.AutomaticEnv()
}

func main() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
}

func wordSepNormalizeFunc(_ *pflag.FlagSet, name string) pflag.NormalizedName {
	from := []string{"_"}
	to := "-"
	for _, sep := range from {
		name = strings.ReplaceAll(name, sep, to)
	}
	return pflag.NormalizedName(name)
}

// getAuthURL returns the OAuth authorization URL for the given host
func getAuthURL(host string) string {
	if host == "" || host == "github.com" {
		return "https://github.com/login/oauth/authorize"
	}
	return fmt.Sprintf("https://%s/login/oauth/authorize", host)
}

// getTokenURL returns the OAuth token URL for the given host
func getTokenURL(host string) string {
	if host == "" || host == "github.com" {
		return "https://github.com/login/oauth/access_token"
	}
	return fmt.Sprintf("https://%s/login/oauth/access_token", host)
}
