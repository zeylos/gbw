package agent

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/zeylos/gbw/internal/api"
	"github.com/zeylos/gbw/internal/config"
	"github.com/zeylos/gbw/internal/notifications"
	"github.com/zeylos/gbw/internal/tlspolicy"
)

const dialNotificationsTimeout = 30 * time.Second

// HubConn is one open notifications connection. *notifications.Client implements it.
type HubConn interface {
	Run(ctx context.Context, handle func(notifications.Event)) error
	Close()
}

// DialNotifications opens the connection to the notifications hub.
type DialNotifications func(ctx context.Context, o notifications.Options) (HubConn, error)

func dialHub(ctx context.Context, o notifications.Options) (HubConn, error) {
	c, err := notifications.Dial(ctx, o)
	if err != nil {
		return nil, err
	}
	return c, nil
}

type notifyState struct {
	mu     sync.Mutex
	active bool
	cancel context.CancelFunc
	// failLogged limits the log to one line for each outage.
	failLogged bool
	// syncing and again keep at most one notification sync in flight and one queued.
	syncing, again bool

	// The next fields limit the effect of a hub that closes each connection at once: they live here, not in one
	// connection, so that a reconnect does not reset them.
	lastSync time.Time
	trailing bool
	timer    *time.Timer
	// nextDial is the earliest time of the next connection. step is the number of failures in a row.
	nextDial time.Time
	step     int
	// loggedDelay is the backoff delay of the last "connection ended" line.
	loggedDelay time.Duration
	// timing replaces the defaults in tests.
	timing notifyTiming
}

type notifyTiming struct {
	syncGap, backoffMin, backoffMax, stable time.Duration
}

const (
	notifySyncGap    = 2 * time.Second
	notifyBackoffMin = 5 * time.Second
	notifyBackoffMax = 10 * time.Minute
	notifyStableTime = 60 * time.Second
)

func (t notifyTiming) withDefaults() notifyTiming {
	if t.syncGap == 0 {
		t.syncGap = notifySyncGap
	}
	if t.backoffMin == 0 {
		t.backoffMin = notifyBackoffMin
	}
	if t.backoffMax == 0 {
		t.backoffMax = notifyBackoffMax
	}
	if t.stable == 0 {
		t.stable = notifyStableTime
	}
	return t
}

// connectionEnded updates the backoff after a connection or a dial ended. It returns true when the caller must
// write the log line of this backoff step.
func (n *notifyState) connectionEnded(up time.Duration) (logIt bool) {
	t := n.timing.withDefaults()
	n.mu.Lock()
	defer n.mu.Unlock()
	if up >= t.stable {
		n.step, n.loggedDelay, n.nextDial = 0, 0, time.Time{}
		return true
	}
	d := t.backoffMin
	for i := 0; i < n.step && d < t.backoffMax; i++ {
		d *= 2
	}
	if d > t.backoffMax {
		d = t.backoffMax
	}
	n.step++
	n.nextDial = time.Now().Add(d)
	if n.loggedDelay == d {
		return false
	}
	n.loggedDelay = d
	return true
}

// subscribeNotifications connects to the hub when no connection is alive. As in rbw, it runs after each successful
// sync, and a failure is only logged. It never blocks the sync.
func (a *Agent) subscribeNotifications(cfg config.Config, token *string) {
	if token == nil || *token == "" {
		return
	}
	tok := *token
	a.mu.Lock()
	stopping, base := a.stopping, a.baseCtx
	a.mu.Unlock()
	a.notif.mu.Lock()
	if stopping || a.notif.active || time.Now().Before(a.notif.nextDial) {
		a.notif.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(base)
	a.notif.active, a.notif.cancel = true, cancel
	a.notif.mu.Unlock()
	go a.runNotifications(ctx, cancel, cfg, tok)
}

func (a *Agent) runNotifications(ctx context.Context, cancel context.CancelFunc, cfg config.Config, token string) {
	var once sync.Once
	release := func() {
		once.Do(func() {
			cancel()
			a.notif.mu.Lock()
			a.notif.active, a.notif.cancel = false, nil
			a.notif.mu.Unlock()
		})
	}
	defer release()
	hubURL, err := api.NotificationsHubURL(cfg.NotificationsURL(), token)
	if err != nil {
		a.notifyFailure(err)
		return
	}
	hc, err := a.hubHTTPClient(cfg)
	if err != nil {
		a.notifyFailure(err)
		return
	}
	dial := a.o.DialNotifications
	if dial == nil {
		dial = dialHub
	}
	dctx, dcancel := context.WithTimeout(ctx, dialNotificationsTimeout)
	conn, err := dial(dctx, notifications.Options{
		HubURL: hubURL, HTTPClient: hc, Header: hubHeader(a.o.Version), Logf: a.logf,
	})
	dcancel()
	if err != nil {
		if ctx.Err() == nil {
			a.notif.connectionEnded(0)
			a.notifyFailure(err)
		}
		return
	}
	a.notif.mu.Lock()
	a.notif.failLogged = false
	a.notif.mu.Unlock()
	connectedAt := time.Now()
	if ctx.Err() != nil {
		conn.Close()
		return
	}
	err = conn.Run(ctx, a.onNotification)
	conn.Close()
	stopped := ctx.Err() != nil
	logIt := !stopped && a.notif.connectionEnded(time.Since(connectedAt))
	// Release before the log line: a sync that follows the line must be able to reconnect.
	release()
	if err != nil && !stopped && logIt {
		a.logf("notifications connection ended: %v", err)
	}
}

// notifyFailure logs "failed to subscribe to notifications" once for each outage. The error never holds the URL.
func (a *Agent) notifyFailure(err error) {
	a.notif.mu.Lock()
	first := !a.notif.failLogged
	a.notif.failLogged = true
	a.notif.mu.Unlock()
	if first {
		a.logf("failed to subscribe to notifications: %v", err)
	}
}

// hubHTTPClient applies the TLS policy of the API client to the WebSocket upgrade.
func (a *Agent) hubHTTPClient(cfg config.Config) (*http.Client, error) {
	o := tlspolicy.Options{
		AllowLegacyCurves: cfg.AllowLegacyTLSCurves,
		AllowTLS12:        cfg.AllowTLS12,
		AllowInsecureHTTP: cfg.AllowInsecureHTTP,
		Warn:              func(m string) { a.logf("%s", m) },
	}
	if cfg.ClientCertPath != nil {
		o.ClientCertPath = *cfg.ClientCertPath
	}
	return tlspolicy.NewClient(o)
}

func hubHeader(version string) http.Header {
	h := http.Header{}
	h.Set("Bitwarden-Client-Name", api.ClientName)
	h.Set("Device-Type", api.DeviceType)
	h.Set("User-Agent", "gbw/"+version)
	h.Set("Bitwarden-Client-Version", api.ClientVersion)
	return h
}

// onNotification runs on the goroutine of the hub connection and must return fast.
func (a *Agent) onNotification(ev notifications.Event) {
	switch ev {
	case notifications.EventLogout:
		a.logf("the notifications hub asked for a logout, locking")
		a.lock()
	case notifications.EventSync:
		a.armSync()
		a.notifySync()
	}
}

func (a *Agent) notifySync() {
	a.notif.mu.Lock()
	gap := a.notif.timing.withDefaults().syncGap
	if wait := time.Until(a.notif.lastSync.Add(gap)); wait > 0 {
		if !a.notif.trailing {
			a.notif.trailing = true
			a.notif.timer = time.AfterFunc(wait, func() {
				a.notif.mu.Lock()
				a.notif.trailing = false
				a.notif.mu.Unlock()
				a.notifySync()
			})
		}
		a.notif.mu.Unlock()
		return
	}
	a.notif.lastSync = time.Now()
	if a.notif.syncing {
		a.notif.again = true
		a.notif.mu.Unlock()
		return
	}
	a.notif.syncing = true
	a.notif.mu.Unlock()
	a.mu.Lock()
	ctx := a.baseCtx
	a.mu.Unlock()
	go func() {
		for {
			if err := a.runSync(ctx); err != nil && !a.syncQuiet() {
				a.logf("failed to sync: %v", err)
			}
			a.syncRuns.Add(1)
			a.notif.mu.Lock()
			if !a.notif.again || ctx.Err() != nil {
				a.notif.syncing, a.notif.again = false, false
				a.notif.mu.Unlock()
				return
			}
			a.notif.again = false
			a.notif.mu.Unlock()
		}
	}()
}

// stopNotifications closes the hub connection at shutdown.
func (a *Agent) stopNotifications() {
	a.notif.mu.Lock()
	cancel := a.notif.cancel
	if a.notif.timer != nil {
		a.notif.timer.Stop()
	}
	a.notif.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}
