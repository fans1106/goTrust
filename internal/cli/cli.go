// SPDX-FileCopyrightText: 2026 Yangtse Su <yangtsesu@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package cli is the headless front-end. It loads the settings, logs in, serves
// the same listeners as the tray app and reports through stdout and the log
// file, without a toolkit anywhere in its dependency graph.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/YangtseSu/goTrust/core/config"
	"github.com/YangtseSu/goTrust/core/handoff"
	"github.com/YangtseSu/goTrust/core/logging"
	"github.com/YangtseSu/goTrust/core/profilelock"
	"github.com/YangtseSu/goTrust/core/prompt/web"
	gotrustproxy "github.com/YangtseSu/goTrust/core/proxy"
	"github.com/YangtseSu/goTrust/core/session"
	"github.com/YangtseSu/goTrust/internal/version"
)

// Exit codes. A supervisor or a script can tell a finished job from a failed
// one, a mistyped command line from a login that never happened, and
// --status's "nobody is using this profile" from its own errors.
const (
	ExitOK         = 0
	ExitFailure    = 1
	ExitUsage      = 2
	ExitNotRunning = 3
)

// program is the name the usage line and the error prefixes carry.
const program = "gotrust-cli"

// Run parses one command line and runs it, returning the process exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet(program, flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "", "TOML settings file (default: the user config directory)")
	status := flags.Bool("status", false,
		"report whether the active profile is in use and print the cached grant, then exit")
	printResources := flags.Bool("print-resources", false,
		"print the grant cached by the last login, then exit")
	pacURL := flags.Bool("pac-url", false,
		"print the PAC URL served while goTrust runs, then exit")
	printPAC := flags.Bool("print-pac", false,
		"print a PAC built from the cached grant, then exit")
	printClash := flags.Bool("print-clash", false,
		"print a Clash/Mihomo rule fragment built from the cached grant, then exit")
	printClashScript := flags.Bool("print-clash-script", false,
		"print a Clash Verge Rev Script built from the cached grant, then exit")
	printClashConfig := flags.Bool("print-clash-config", false,
		"print a complete standalone Mihomo config built from the cached grant, then exit")
	asJSON := flags.Bool("json", false, "encode the reported grant and status as JSON")
	printURL := flags.Bool("print-url", false,
		"print the URL of an interactive login step instead of opening a browser")
	promptLang := flags.String("prompt-lang", "en",
		"language of the interactive login pages: en or zh")
	resetLoginData := flags.Bool("reset-login-data", false,
		"remove the active profile's stored session material (cookies, sign key, sid ticket) and exit")
	showVersion := flags.Bool("version", false, "print the version and exit")

	switch err := flags.Parse(args); {
	case errors.Is(err, flag.ErrHelp):
		return ExitOK
	case err != nil:
		return ExitUsage
	}
	if flags.NArg() > 0 {
		fmt.Fprintf(stderr, "%s: unexpected argument %q\n", program, flags.Arg(0))
		return ExitUsage
	}
	if *promptLang != "en" && *promptLang != "zh" {
		fmt.Fprintf(stderr, "%s: --prompt-lang must be en or zh\n", program)
		return ExitUsage
	}
	commands := 0
	for _, command := range []bool{*status, *printResources, *pacURL, *printPAC, *printClash, *printClashScript, *printClashConfig, *resetLoginData} {
		if command {
			commands++
		}
	}
	if commands > 1 {
		fmt.Fprintf(stderr, "%s: the reporting commands are separate\n", program)
		return ExitUsage
	}
	if *showVersion {
		// Print the version before loading the settings: it has to work on a
		// host that has no configuration yet.
		fmt.Fprintf(stdout, "%s %s\n", program, version.Version)
		return ExitOK
	}

	cfg, path, err := config.LoadOrCreate(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "settings: %v\n", err)
		return ExitFailure
	}
	switch {
	case *status:
		return reportStatus(stdout, stderr, cfg.Active().Name, path, cfg.ActiveID(), *asJSON)
	case *printResources:
		return reportCachedGrant(stdout, stderr, path, *asJSON)
	case *pacURL:
		return reportPACURL(stdout, stderr, cfg)
	case *printPAC:
		return reportRender(stdout, stderr, cfg, path, "pac")
	case *printClash:
		return reportRender(stdout, stderr, cfg, path, "clash")
	case *printClashScript:
		return reportRender(stdout, stderr, cfg, path, "clash-script")
	case *printClashConfig:
		return reportRender(stdout, stderr, cfg, path, "clash-config")
	case *resetLoginData:
		return removeLoginData(stdout, stderr, cfg, path)
	default:
		return runSession(stdout, stderr, cfg, path, *asJSON, *printURL, *promptLang)
	}
}

// runSession is the long-running command: log in, publish the listeners, print
// the grant, and stay up until a signal or a failure that needs a person.
func runSession(stdout, stderr io.Writer, cfg config.Config, configPath string, asJSON, printURL bool, promptLang string) int {
	if err := cfg.Validate(); err != nil {
		fmt.Fprintf(stderr, "settings: %v\n", err)
		return ExitFailure
	}

	logf, closeLog := openLog(cfg, stderr)
	defer closeLog()

	// The tray app takes the same lock before its login. A profile already held
	// by another instance has one client data file and one tunnel identity, and
	// two live logins would overwrite each other's session.
	lock, err := profilelock.Acquire(configPath, cfg.ActiveID())
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return ExitFailure
	}
	defer func() {
		if err := lock.Release(); err != nil {
			logf("release the profile lock: %v", err)
		}
	}()

	failures := make(chan string, 1)
	// The URL goes to stderr, not to the log file: it is the one line a person
	// on a host without a display has to read, and it stays out of the history.
	// The terminal and the logs stay English. The browser pages follow the
	// flag alone, never the environment: en by default, zh on request.
	promptOptions := web.Options{
		Print:    func(link string) { fmt.Fprintf(stderr, "prompt: %s\n", link) },
		Logf:     logf,
		Language: promptLang,
	}
	if !printURL {
		promptOptions.Open = web.OpenBrowser
	}
	prompter := web.New(promptOptions)

	manager := session.New(session.Options{
		Config:         func() config.Config { return cfg },
		Logf:           logf,
		Prompt:         prompter.Handler,
		ChooseAuth:     prompter.ChooseAuth,
		ChangePassword: prompter.ChangePassword,
		// A forced change leaves the pending login unusable, so the manager
		// retries with this credential. The retry reads Config, which is why
		// the new password is stored before it runs.
		OnPasswordChanged: func(profile, newPassword string) {
			saveChangedPassword(&cfg, configPath, profile, newPassword, logf)
		},
		// The reconnect ladder retries a transient loss itself. A failure that
		// needs a person cannot recover in a process nobody is watching, so it
		// ends the run with the reason instead of waiting forever.
		OnState: func(state session.State) {
			if state.Phase != session.PhaseFailed || !state.Attention {
				return
			}
			select {
			case failures <- state.Detail:
			default:
			}
		},
		ResourceCachePath: config.ResourcesPath(configPath),
		ClientVersion:     version.Version,
	})

	if listen := cfg.Active().Hand.Address(); listen != "" {
		pac := handoff.New(listen, func() handoff.Snapshot {
			return handoff.FromState(cfg, manager.State())
		}, logf)
		if err := pac.Start(context.Background()); err != nil {
			logf("handoff: %v", err)
		} else {
			defer func() { _ = pac.Close() }()
			logf("PAC at %s", pac.URL())
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := manager.Login(ctx); err != nil {
		if ctx.Err() != nil {
			logf("connect cancelled")
			return ExitOK
		}
		fmt.Fprintf(stderr, "connect: %v\n", err)
		return ExitFailure
	}
	defer manager.Logout()

	profile := cfg.Active()
	socks5, httpBind := profile.ProxyAddresses()
	proxyCtx, cancelProxy := context.WithCancel(context.Background())
	defer cancelProxy()

	server, err := gotrustproxy.New(gotrustproxy.Options{
		SOCKS5Bind: socks5,
		HTTPBind:   httpBind,
		AllowedIPs: profile.Proxy.AllowedIPs,
		Dial:       manager.Dial,
		Resolver:   manager,
		Logf:       logf,
	})
	if err != nil {
		fmt.Fprintf(stderr, "proxy: %v\n", err)
		return ExitFailure
	}
	if err := server.Start(proxyCtx); err != nil {
		fmt.Fprintf(stderr, "proxy: %v\n", err)
		return ExitFailure
	}
	defer func() { _ = server.Close() }()
	names := make([]string, 0, len(server.Listeners()))
	for _, listener := range server.Listeners() {
		names = append(names, listener.Protocol+" "+listener.Address)
	}
	logf("serving %s", strings.Join(names, ", "))

	state := manager.State()
	printGrant(stdout, liveGrant{
		Profile:   cfg.Active().Name,
		Gateway:   gatewayAddress(cfg),
		TunnelIP:  state.ClientIP,
		Resources: state.Resources,
	}, asJSON)

	select {
	case <-ctx.Done():
		logf("shutting down")
		return ExitOK
	case detail := <-failures:
		fmt.Fprintf(stderr, "session failed: %s\n", detail)
		return ExitFailure
	}
}

// saveChangedPassword replaces the credential a forced change accepted. The
// in-memory settings are updated even when the file cannot be written: the
// manager retries the login with them, and a read-only settings file must not
// turn an accepted change into a failed login. The file gets the copy ForDisk
// allows, so a profile that does not store passwords keeps the new one only for
// this run.
func saveChangedPassword(cfg *config.Config, configPath, profileID, newPassword string, logf func(string, ...any)) {
	next := cfg.Clone()
	index := next.ProfileIDIndex(profileID)
	if index < 0 {
		logf("changed password for unknown profile %q; not stored", profileID)
		return
	}
	next.Profiles[index].Auth.Password = newPassword
	name := next.Profiles[index].Name
	*cfg = next
	if err := config.SaveFile(configPath, next.ForDisk()); err != nil {
		logf("save the changed password: %v", err)
		return
	}
	logf("stored the changed password for profile %s", name)
}

// openLog opens the log file and mirrors it to stderr, which is where a
// headless run's operator looks. A log file that cannot be opened degrades to
// stderr instead of stopping the login.
func openLog(cfg config.Config, stderr io.Writer) (func(string, ...any), func()) {
	logger, err := logging.New(logging.Options{
		Verbose: cfg.Active().Log.Verbose,
		Mirror:  stderr,
	})
	if err != nil {
		fmt.Fprintf(stderr, "logging: %v; continuing on stderr\n", err)
		log.SetOutput(stderr)
		return log.New(stderr, "", log.LstdFlags).Printf, func() {}
	}
	// The aTrust client logs through the standard library's global logger, so
	// pointing that at the same writer is the whole bridge.
	log.SetOutput(logger)
	if cfg.Active().Log.Verbose {
		session.SetProtocolDebug(true)
	}
	return logger.Printf, func() {
		_ = logger.Close()
		log.SetOutput(io.Discard)
	}
}
