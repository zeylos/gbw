// Package agent is the background agent of gbw. One agent runs for each profile. It holds the vault keys in
// protected memory, answers the CLI on a Unix socket, asks for secrets through pinentry, locks after a timeout,
// and syncs. It follows the rbw agent (actions.rs, agent.rs, state.rs) and adds the reprompt index.
package agent

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zeylos/gbw/internal/api"
	"github.com/zeylos/gbw/internal/clipboard"
	"github.com/zeylos/gbw/internal/config"
	"github.com/zeylos/gbw/internal/db"
	"github.com/zeylos/gbw/internal/dirs"
	"github.com/zeylos/gbw/internal/ipc"
	"github.com/zeylos/gbw/internal/keys"
	"github.com/zeylos/gbw/internal/pinentry"
	"github.com/zeylos/gbw/internal/sshagent"
	"github.com/zeylos/gbw/internal/sso"
	"github.com/zeylos/gbw/internal/twofactor"
)

// ErrAlreadyRunning means that another agent listens on the socket of the profile.
var ErrAlreadyRunning = ipc.ErrAlreadyRunning

const (
	defaultProfile = "default"
	// promptTimeout bounds one dialogue. A client that disconnects or a lock ends it sooner.
	promptTimeout = 30 * time.Minute
	// maxTimer bounds a timer duration so that it cannot overflow.
	maxTimer  = 100 * 365 * 24 * time.Hour
	quitDelay = 200 * time.Millisecond
)

// Options configures an Agent. A nil test seam selects the production default.
type Options struct {
	Profile string
	// Paths holds the directories of the profile.
	Paths   dirs.Paths
	Version string
	// Log receives the agent log. Every text passes api.SanitizeMessage first.
	Log func(format string, args ...any)

	NewPinentry func(program string) pinentry.Runner
	// NewAPI builds the API client. The default is api.NewFromConfig.
	NewAPI func(cfg config.Config, deviceID string) (*api.Client, error)
	// Clock drives the lock timer, the sync timer, and the clipboard timer.
	Clock clipboard.Clock
	// Clipboard selects the clipboard tool.
	Clipboard func(env map[string]string) (clipboard.Backend, error)
	// Asserter gives access to a security key. Nil means that no device exists.
	Asserter twofactor.Asserter
	// SSO replaces the browser step of the SSO login (config key sso_id). Nil means sso.Obtain.
	SSO func(ctx context.Context, o sso.Options) (sso.Result, error)
	// DialNotifications opens the hub connection. Nil means notifications.Dial.
	DialNotifications DialNotifications
}

// Agent is the state of one agent process.
type Agent struct {
	o     Options
	clock clipboard.Clock

	ready     chan struct{}
	readyOnce sync.Once

	// flow lets one prompt flow run at a time. mu is never held while a flow waits or prompts.
	flow   chan struct{}
	syncMu sync.Mutex
	own    ownSet
	guard  repromptGuard

	mu        sync.Mutex
	vault     *keys.Vault
	idx       *index
	snap      *db.DB
	epoch     uint64
	flows     map[uint64]context.CancelFunc
	flowSeq   uint64
	lastEnv   ipc.Request
	lockTimer clipboard.Timer
	lockGen   uint64
	syncTimer clipboard.Timer
	syncGen   uint64
	lastSync  time.Time
	// digest is the db.Digest of the last db that this process sealed and saved while unlocked. It never survives a
	// restart, and a sync while locked never sets it.
	digest     [32]byte
	haveDigest bool
	stopping   bool
	notif      notifyState
	sess       sessionState
	baseCtx    context.Context
	stopServe  context.CancelFunc
	clip       *clipboard.Manager
	deviceID   string

	cfgMu    sync.Mutex
	cfgFile  os.FileInfo
	cfgValue config.Config
	cfgErr   error

	confirmSem chan struct{}

	testRemove atomic.Pointer[func(string) error]
	syncRuns   atomic.Int64

	pathMu   sync.Mutex
	pathSeen map[string]bool

	infoMu   sync.Mutex
	infoFile os.FileInfo
	infoPath string
	infoIn   bool
}

// New checks the options and returns an Agent. It touches no file.
func New(o Options) (*Agent, error) {
	if o.Profile == "" {
		o.Profile = defaultProfile
	}
	if err := dirs.ValidateProfileName(o.Profile); err != nil {
		return nil, err
	}
	if o.Paths.Runtime == "" || o.Paths.Cache == "" || o.Paths.Config == "" || o.Paths.Data == "" {
		return nil, errors.New("agent: the profile directories are not set")
	}
	if o.Log == nil {
		o.Log = func(string, ...any) {}
	}
	if o.Clock == nil {
		o.Clock = clipboard.RealClock
	}
	a := &Agent{
		o: o, clock: o.Clock, guard: repromptGuard{clock: o.Clock},
		ready:      make(chan struct{}),
		flow:       make(chan struct{}, 1),
		confirmSem: make(chan struct{}, 1),
		flows:      map[uint64]context.CancelFunc{},
		baseCtx:    context.Background(),
	}
	if o.NewPinentry == nil {
		a.o.NewPinentry = func(program string) pinentry.Runner { return pinentry.NewWithLog(program, a.logf) }
	}
	if o.NewAPI == nil {
		a.o.NewAPI = func(cfg config.Config, deviceID string) (*api.Client, error) {
			return api.NewFromConfig(cfg, deviceID, o.Version, func(m string) { a.logf("%s", m) })
		}
	}
	return a, nil
}

// Ready returns a channel that closes when the socket accepts connections. It stays open when Serve fails.
func (a *Agent) Ready() <-chan struct{} { return a.ready }

func (a *Agent) logf(format string, args ...any) {
	a.o.Log("%s", api.SanitizeMessage(fmt.Sprintf(format, args...)))
}

// stdLogWriter sends the output of the standard log package through logf. Library code, such as the SSH agent
// server of x/crypto, writes there, and the text must not bypass the sanitiser.
type stdLogWriter struct{ a *Agent }

func (w stdLogWriter) Write(p []byte) (int, error) {
	w.a.logf("log: %s", strings.TrimRight(string(p), "\r\n"))
	return len(p), nil
}

func (a *Agent) routeStdLog() {
	log.SetFlags(0)
	log.SetPrefix("")
	log.SetOutput(stdLogWriter{a})
}

// profileLabel is the name that the prompts show: gbw for the default profile, else gbw-<profile>.
func (a *Agent) profileLabel() string {
	if a.o.Profile == defaultProfile {
		return "gbw"
	}
	return "gbw-" + a.o.Profile
}

// LastEnvironment returns the terminal and the variables of the last request. A prompt that has no client of its
// own (the SSH agent) uses them.
func (a *Agent) LastEnvironment() (tty string, env map[string]string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	env = make(map[string]string, len(a.lastEnv.Env))
	for k, v := range a.lastEnv.Env {
		env[k] = v
	}
	return a.lastEnv.TTY, env
}

func (a *Agent) rememberEnv(req ipc.Request) {
	env := make(map[string]string, len(req.Env))
	for k, v := range req.Env {
		env[k] = v
	}
	a.mu.Lock()
	a.lastEnv = ipc.Request{TTY: req.TTY, Env: env}
	a.mu.Unlock()
}

func hostOf(cfg config.Config) (string, error) {
	raw := cfg.BaseURL()
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("failed to parse base url: %w", err)
	}
	h := u.Hostname()
	if h == "" {
		return "", fmt.Errorf("couldn't find host in gbw base url %s", raw)
	}
	if strings.Contains(h, ":") {
		h = "[" + h + "]"
	}
	return h, nil
}

// hostLabel gives a host for a prompt that does not need one in the rbw text.
func hostLabel(cfg config.Config) string {
	h, err := hostOf(cfg)
	if err != nil {
		return "unknown host"
	}
	return h
}

func (a *Agent) loginDesc(host string) string {
	s := "Log in to " + host
	if a.o.Profile != defaultProfile {
		s += " (profile '" + a.profileLabel() + "')"
	}
	return s
}

func (a *Agent) unlockDesc(cfg config.Config) string {
	s := "Unlock the local database for '" + a.profileLabel() + "'"
	if a.o.Profile != defaultProfile {
		s += " (" + hostLabel(cfg) + ")"
	}
	return s
}

func (a *Agent) repromptDesc(cfg config.Config, names []string, peer string) string {
	s := repromptHead(names, peer)
	s += "Accessing this entry requires the master password"
	if a.o.Profile != defaultProfile {
		s += " for '" + a.profileLabel() + "' (" + hostLabel(cfg) + ")"
	}
	return s
}

// repromptHead lists the entries and the requester, with a blank line after them.
func repromptHead(names []string, peer string) string {
	s := ""
	if len(names) > 0 {
		label := "Entry:     "
		if len(names) > 1 {
			label = "Entries:   "
		}
		shown, more := names, 0
		if len(shown) > maxDescEntries {
			shown, more = shown[:maxDescEntries], len(shown)-maxDescEntries
		}
		s = label + strings.Join(shown, ", ")
		if more > 0 {
			s += fmt.Sprintf(" and %d more", more)
		}
		s += "\n"
	}
	if peer != "" {
		s += "Requester: " + peer + "\n"
	}
	if s != "" {
		s += "\n"
	}
	return s
}

// suffix is added to the text of a second-factor prompt in a named profile.
func (a *Agent) suffix(cfg config.Config) string {
	if a.o.Profile == defaultProfile {
		return ""
	}
	return " (profile '" + a.profileLabel() + "', " + hostLabel(cfg) + ")"
}

func (a *Agent) deviceIDValue() (string, error) {
	a.mu.Lock()
	id := a.deviceID
	a.mu.Unlock()
	if id != "" {
		return id, nil
	}
	id, err := config.DeviceID(a.o.Paths)
	if err != nil {
		return "", err
	}
	a.mu.Lock()
	a.deviceID = id
	a.mu.Unlock()
	return id, nil
}

func (a *Agent) newAPI(cfg config.Config) (*api.Client, error) {
	id, err := a.deviceIDValue()
	if err != nil {
		return nil, wrap("failed to read the device id", err)
	}
	return a.o.NewAPI(cfg, id)
}

// loadConfig re-reads the config file when it changed. rbw reads it for each operation.
func (a *Agent) loadConfig() (config.Config, error) {
	path := a.o.Paths.ConfigFile()
	fi, statErr := os.Lstat(path)
	a.cfgMu.Lock()
	defer a.cfgMu.Unlock()
	if statErr == nil && a.cfgFile != nil && os.SameFile(a.cfgFile, fi) &&
		a.cfgFile.ModTime().Equal(fi.ModTime()) && a.cfgFile.Size() == fi.Size() {
		return a.cfgValue, a.cfgErr
	}
	cfg, _, err := config.Load(a.o.Paths)
	if err != nil {
		err = wrap("failed to load config from "+path, err)
	}
	a.cfgFile, a.cfgValue, a.cfgErr = nil, cfg, err
	if statErr == nil {
		a.cfgFile = fi
	}
	return cfg, err
}

// opConfig is loadConfig plus the validation that every operation with the server needs.
func (a *Agent) opConfig() (config.Config, error) {
	cfg, err := a.loadConfig()
	if err != nil {
		return cfg, err
	}
	if err := cfg.Validate(); err != nil {
		for _, is := range cfg.Issues() {
			if errors.Is(is.Err, config.ErrNoEmail) {
				return cfg, errors.New("failed to find email address in config")
			}
		}
		return cfg, err
	}
	return cfg, nil
}

func (a *Agent) dbPath(cfg config.Config) string {
	email := ""
	if cfg.Email != nil {
		email = *cfg.Email
	}
	return a.o.Paths.DBFile(cfg.ServerName(), email)
}

func (a *Agent) loadStore(cfg config.Config) (*db.DB, error) {
	path := a.dbPath(cfg)
	d, err := db.Load(path)
	if err != nil {
		return nil, wrap("failed to load db from "+path, err)
	}
	return d, nil
}

func (a *Agent) unlocked() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.vault != nil
}

func (a *Agent) currentEpoch() uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.epoch
}

// flowRun runs fn as the only prompt flow. A lock request, a timeout lock, or the end of ctx cancels the context
// of fn. The result of a flow that a lock interrupted is the lock text.
func (a *Agent) flowRun(ctx context.Context, fn func(ctx context.Context, epoch uint64) error) error {
	start := a.currentEpoch()
	select {
	case a.flow <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-a.flow }()
	fctx, cancel := context.WithCancel(ctx)
	defer cancel()
	a.mu.Lock()
	if a.epoch != start || a.stopping {
		a.mu.Unlock()
		return errors.New(textLockedDuring)
	}
	a.flowSeq++
	id := a.flowSeq
	a.flows[id] = cancel
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		delete(a.flows, id)
		a.mu.Unlock()
	}()
	err := fn(fctx, start)
	if err != nil && a.currentEpoch() != start && ctx.Err() == nil {
		return errors.New(textLockedDuring)
	}
	return err
}

// install makes v the unlocked vault. It destroys v when a lock happened since epoch.
func (a *Agent) install(v *keys.Vault, store *db.DB, state cacheState, epoch uint64) error {
	ix := buildIndex(store, state)
	snap := keyMaterial(store)
	a.mu.Lock()
	if a.epoch != epoch || a.stopping {
		a.mu.Unlock()
		v.Destroy()
		return errors.New(textLockedDuring)
	}
	old := a.vault
	a.vault, a.idx, a.snap = v, ix, snap
	a.mu.Unlock()
	old.Destroy()
	return nil
}

func keyMaterial(d *db.DB) *db.DB {
	c := &db.DB{Version: db.Version, UnlockMethod: d.UnlockMethod, RPID: d.RPID}
	c.PRFOptions = append([]db.PRFOption(nil), d.PRFOptions...)
	if d.KDF != nil {
		k := *d.KDF
		c.KDF = &k
	}
	if d.ProtectedKey != nil {
		s := *d.ProtectedKey
		c.ProtectedKey = &s
	}
	if d.ProtectedPrivateKey != nil {
		s := *d.ProtectedPrivateKey
		c.ProtectedPrivateKey = &s
	}
	c.ProtectedOrgKeys = make(map[string]string, len(d.ProtectedOrgKeys))
	for k, v := range d.ProtectedOrgKeys {
		c.ProtectedOrgKeys[k] = v
	}
	return c
}

// lock wipes the keys, drops the index and the approvals, stops the timer, cancels the prompt flows, and clears the
// clipboard. It is safe to call when the agent is locked.
func (a *Agent) lock() {
	a.mu.Lock()
	v := a.vault
	a.vault, a.idx, a.snap = nil, nil, nil
	a.epoch++
	a.lockGen++
	if a.lockTimer != nil {
		a.lockTimer.Stop()
		a.lockTimer = nil
	}
	cancels := make([]context.CancelFunc, 0, len(a.flows))
	for _, c := range a.flows {
		cancels = append(cancels, c)
	}
	a.mu.Unlock()
	for _, c := range cancels {
		c()
	}
	v.Destroy()
	a.clearClipboard()
}

func (a *Agent) clearClipboard() {
	a.mu.Lock()
	m := a.clip
	a.mu.Unlock()
	if m == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := m.ClearNow(ctx); err != nil {
		a.logf("clipboard clear failed: %v", err)
	}
}

func timerDuration(sec uint64) time.Duration {
	if sec > uint64(maxTimer/time.Second) {
		return maxTimer
	}
	return time.Duration(sec) * time.Second
}

// setTimeout resets the lock timer. The duration comes from the config file as it is now.
func (a *Agent) setTimeout() {
	a.touchSession()
	cfg, err := a.loadConfig()
	secs := cfg.LockTimeout
	if err != nil || secs == 0 {
		secs = config.DefaultLockTimeout
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.stopping {
		return
	}
	if a.lockTimer != nil {
		a.lockTimer.Stop()
	}
	a.lockGen++
	gen := a.lockGen
	a.lockTimer = a.clock.AfterFunc(timerDuration(secs), func() { a.timeoutFired(gen) })
}

func (a *Agent) timeoutFired(gen uint64) {
	a.mu.Lock()
	stale := gen != a.lockGen
	a.mu.Unlock()
	if stale {
		return
	}
	a.logf("lock timeout reached, locking")
	a.lock()
}

// armSync arms the sync timer. A sync_interval of 0 disables it.
func (a *Agent) armSync() {
	cfg, err := a.loadConfig()
	if err != nil {
		cfg = config.Default()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.syncTimer != nil {
		a.syncTimer.Stop()
		a.syncTimer = nil
	}
	a.syncGen++
	if a.stopping || cfg.SyncInterval == 0 {
		return
	}
	gen := a.syncGen
	a.syncTimer = a.clock.AfterFunc(timerDuration(cfg.SyncInterval), func() { a.syncFired(gen) })
}

func (a *Agent) syncFired(gen uint64) {
	a.mu.Lock()
	stale := gen != a.syncGen
	ctx := a.baseCtx
	a.mu.Unlock()
	if stale {
		return
	}
	a.armSync()
	go func() {
		if err := a.runSync(ctx); err != nil && !a.syncQuiet() {
			a.logf("failed to sync: %v", err)
		}
		a.syncRuns.Add(1)
	}()
}

// Serve listens on the socket of the profile until a quit request or the end of ctx. It then wipes the keys and
// clears the clipboard, and returns nil.
func (a *Agent) Serve(ctx context.Context) error {
	a.routeStdLog()
	if err := a.prepareRuntimeDir(); err != nil {
		return err
	}
	ln, err := ipc.Listen(a.o.Paths.Socket())
	if err != nil {
		return err
	}
	ln.Logf = a.logf
	sl, err := sshagent.Listen(a.o.Paths.SSHSocket())
	if err != nil {
		ln.Close()
		return fmt.Errorf("ssh agent socket: %w", err)
	}
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	a.mu.Lock()
	a.baseCtx, a.stopServe = sctx, cancel
	a.mu.Unlock()
	if _, err := a.deviceIDValue(); err != nil {
		a.logf("device id: %v", err)
	}
	a.startSession()
	a.armSync()
	a.readyOnce.Do(func() { close(a.ready) })
	sshDone := make(chan struct{})
	go func() {
		defer close(sshDone)
		if err := sl.Serve(sctx, sshBackend{a}); err != nil {
			a.logf("ssh agent socket stopped: %v", err)
		}
	}()
	err = ln.Serve(sctx, a)
	cancel()
	<-sshDone
	a.shutdown()
	return err
}

// prepareRuntimeDir creates a missing runtime directory. An existing one must be private: the agent never repairs it.
func (a *Agent) prepareRuntimeDir() error {
	dir := a.o.Paths.Runtime
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		if err := dirs.EnsurePrivateDir(dir); err != nil {
			return fmt.Errorf("runtime directory %s: %w", dir, err)
		}
	}
	if err := dirs.CheckPrivateDir(dir); err != nil {
		return fmt.Errorf("runtime directory %s: %w (mode 0700 and your own user are required)", dir, err)
	}
	return nil
}

func (a *Agent) shutdown() {
	a.mu.Lock()
	a.stopping = true
	if a.syncTimer != nil {
		a.syncTimer.Stop()
		a.syncTimer = nil
	}
	a.syncGen++
	a.mu.Unlock()
	a.sessionShutdown()
	a.stopNotifications()
	a.lock()
}

func (a *Agent) quit() {
	a.lock()
	a.mu.Lock()
	stop := a.stopServe
	a.mu.Unlock()
	if stop != nil {
		time.AfterFunc(quitDelay, stop)
	}
}
