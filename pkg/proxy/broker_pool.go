package proxy

import (
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	brokerQuotaCooldown       = 90 * time.Second
	brokerUnreachableCooldown = 60 * time.Second
	brokerMaxStreams          = 8
)

// udpAllocateTimeout bounds the UDP TURN Allocate attempt when AllowTCPFallback
// is enabled, so UDP-blocked networks switch smoothly to TCP without tripping
// on brief mobile jitter. Var for tests.
var udpAllocateTimeout = 3500 * time.Millisecond

// tcpAllocateTimeout bounds TCP TURN Allocate attempts in broker mode so a
// stalled TCP socket cannot hang a worker until pion's full transaction timeout.
var tcpAllocateTimeout = 8 * time.Second

// brokerUDPBlockedTTL caps how long the broker pool stays in TCP-only fallback
// after a UDP allocate failure, so a transient mobile spike cannot trap the
// entire session on TCP (which mobile carriers frequently RST). Var for tests.
var brokerUDPBlockedTTL = 2 * time.Minute

// BrokerLease describes a quota-safe TURN lease issued by the subscription backend.
// Each stream uses a distinct TURN server IP so per-(TURN_IP, username) quota is respected.
type BrokerLease struct {
	LeaseID                    string    `json:"lease_id"`
	Provider                   string    `json:"provider"`
	Username                   string    `json:"username"`
	Credential                 string    `json:"credential"`
	Servers                    []string  `json:"servers"`
	BackupServers              []string  `json:"backup_servers,omitempty"`
	Streams                    int       `json:"streams"`
	OmitRequestedAddressFamily bool      `json:"omit_requested_address_family"`
	SendRefreshZeroOnClose     bool      `json:"send_refresh_zero_on_close"`
	ExpiresAt                  time.Time `json:"expires_at"`
	RefreshAfter               time.Time `json:"refresh_after"`
}

// BrokerHealthSnapshot reports current relay health for a broker-managed proxy
// so the host (Android VPN service) can trigger immediate lease rotation.
type BrokerHealthSnapshot struct {
	LeaseID          string   `json:"lease_id"`
	ActiveRelays     int      `json:"active_relays"`
	FailedServers    []string `json:"failed_servers,omitempty"`
	AuthFailed       bool     `json:"auth_failed"`
	AuthError        string   `json:"auth_error,omitempty"`
	NeedsRotation    bool     `json:"needs_rotation"`
	UsingTCPFallback bool     `json:"using_tcp_fallback"`
}

func validateBrokerLease(in BrokerLease) (BrokerLease, error) {
	out := in
	out.LeaseID = strings.TrimSpace(out.LeaseID)
	out.Provider = strings.TrimSpace(out.Provider)
	out.Username = strings.TrimSpace(out.Username)
	out.Credential = strings.TrimSpace(out.Credential)
	if out.Username == "" || out.Credential == "" {
		return BrokerLease{}, errors.New("broker lease: username and credential are required")
	}
	seen := make(map[string]struct{}, len(out.Servers)+len(out.BackupServers))
	cleanServers := make([]string, 0, len(out.Servers))
	for _, raw := range out.Servers {
		addr := strings.TrimSpace(raw)
		if addr == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(addr); err != nil {
			return BrokerLease{}, fmt.Errorf("broker lease: invalid server %q: %w", addr, err)
		}
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		cleanServers = append(cleanServers, addr)
	}
	if len(cleanServers) == 0 {
		return BrokerLease{}, errors.New("broker lease: at least one server is required")
	}
	cleanBackups := make([]string, 0, len(out.BackupServers))
	for _, raw := range out.BackupServers {
		addr := strings.TrimSpace(raw)
		if addr == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(addr); err != nil {
			return BrokerLease{}, fmt.Errorf("broker lease: invalid backup server %q: %w", addr, err)
		}
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		cleanBackups = append(cleanBackups, addr)
	}
	out.Servers = cleanServers
	out.BackupServers = cleanBackups
	if out.Streams <= 0 || out.Streams > len(cleanServers) {
		out.Streams = len(cleanServers)
	}
	if out.Streams > brokerMaxStreams {
		out.Streams = brokerMaxStreams
	}
	return out, nil
}

type brokerServerFailure struct {
	until  time.Time
	reason string
}

// brokerPool enforces strictly 1 active TURN allocation per (TURN_IP, username),
// handles failover to BackupServers, supports hot lease updates without tearing
// down live sessions, and tracks per-network UDP->TCP fallback state.
type brokerPool struct {
	mu            sync.Mutex
	lease         BrokerLease
	inUse         map[string]int // turnAddr -> connIdx
	connAssigned  map[int]string // connIdx -> turnAddr
	failed        map[string]brokerServerFailure
	authFailed    bool
	authError     string
	needsRotation bool
	stamp         uint64
	wakeCh        chan struct{}
	now           func() time.Time

	udpBlockedUntil atomic.Int64 // UnixNano deadline until which UDP is skipped; 0 = try UDP
}

func newBrokerPool(lease BrokerLease) (*brokerPool, error) {
	clean, err := validateBrokerLease(lease)
	if err != nil {
		return nil, err
	}
	return &brokerPool{
		lease:        clean,
		inUse:        make(map[string]int, len(clean.Servers)+len(clean.BackupServers)),
		connAssigned: make(map[int]string, clean.Streams),
		failed:       make(map[string]brokerServerFailure),
		wakeCh:       make(chan struct{}),
		now:          time.Now,
	}, nil
}

func (bp *brokerPool) currentTime() time.Time {
	if bp.now != nil {
		return bp.now()
	}
	return time.Now()
}

func (bp *brokerPool) broadcastLocked() {
	close(bp.wakeCh)
	bp.wakeCh = make(chan struct{})
}

func (bp *brokerPool) wakeChannel() <-chan struct{} {
	bp.mu.Lock()
	ch := bp.wakeCh
	bp.mu.Unlock()
	return ch
}

// acquire assigns a unique TURN server IP to connIdx (strictly 1 active allocation
// per TURN IP). Primary Servers[connIdx%len] is preferred; failed or busy relays
// fall back to other free primary servers and then to BackupServers.
func (bp *brokerPool) acquire(connIdx int) (string, *TURNCreds, int, uint64, error) {
	bp.mu.Lock()
	defer bp.mu.Unlock()

	now := bp.currentTime()

	// Release any stale assignment for this connIdx before selecting a relay.
	if prev, ok := bp.connAssigned[connIdx]; ok {
		if holder, exists := bp.inUse[prev]; exists && holder == connIdx {
			delete(bp.inUse, prev)
		}
		delete(bp.connAssigned, connIdx)
	}

	// Build candidate list in preference order:
	// 1) connIdx's primary slot
	// 2) other primary servers
	// 3) backup servers
	ordered := make([]string, 0, len(bp.lease.Servers)+len(bp.lease.BackupServers))
	if len(bp.lease.Servers) > 0 {
		start := 0
		if connIdx > 0 {
			start = connIdx % len(bp.lease.Servers)
		}
		for i := 0; i < len(bp.lease.Servers); i++ {
			ordered = append(ordered, bp.lease.Servers[(start+i)%len(bp.lease.Servers)])
		}
	}
	ordered = append(ordered, bp.lease.BackupServers...)

	var chosen string
	var earliestCooldownAddr string
	var earliestCooldownUntil time.Time

	for _, addr := range ordered {
		if _, busy := bp.inUse[addr]; busy {
			continue
		}
		fail, isFailed := bp.failed[addr]
		if !isFailed || !now.Before(fail.until) {
			if isFailed {
				delete(bp.failed, addr)
			}
			chosen = addr
			break
		}
		if earliestCooldownAddr == "" || fail.until.Before(earliestCooldownUntil) {
			earliestCooldownAddr = addr
			earliestCooldownUntil = fail.until
		}
	}

	// If every non-busy server is currently in cooldown, fall back to the one
	// whose cooldown expires soonest so a transient blip cannot permanently stall
	// the tunnel while rotation is in flight.
	if chosen == "" && earliestCooldownAddr != "" {
		chosen = earliestCooldownAddr
	}
	if chosen == "" {
		return "", nil, connIdx, 0, errors.New("broker pool: all TURN relays are currently in use")
	}

	bp.inUse[chosen] = connIdx
	bp.connAssigned[connIdx] = chosen
	bp.stamp++
	stamp := bp.stamp

	creds := &TURNCreds{
		Username:  bp.lease.Username,
		Password:  bp.lease.Credential,
		Address:   chosen,
		Addresses: []string{chosen},
	}
	return chosen, creds, connIdx, stamp, nil
}

// release frees connIdx's hold on addr so it can be reused cleanly.
func (bp *brokerPool) release(connIdx int, addr string) {
	bp.mu.Lock()
	changed := false
	if addr != "" {
		if holder, ok := bp.inUse[addr]; ok && holder == connIdx {
			delete(bp.inUse, addr)
			changed = true
		}
	}
	if assigned, ok := bp.connAssigned[connIdx]; ok {
		if addr == "" || assigned == addr {
			if holder, exists := bp.inUse[assigned]; exists && holder == connIdx {
				delete(bp.inUse, assigned)
				changed = true
			}
			delete(bp.connAssigned, connIdx)
		}
	}
	if changed {
		bp.broadcastLocked()
	}
	bp.mu.Unlock()
}

// markFailed records a relay failure (486 quota, 401 auth, or unreachable)
// and flags rotation when remaining healthy servers drop below lease.Streams.
func (bp *brokerPool) markFailed(addr string, reason string, authErr bool) {
	bp.mu.Lock()
	now := bp.currentTime()
	if authErr {
		bp.authFailed = true
		bp.authError = reason
		bp.needsRotation = true
	}
	if addr != "" {
		cooldown := brokerUnreachableCooldown
		if strings.Contains(reason, "486") || strings.Contains(reason, "quota") {
			cooldown = brokerQuotaCooldown
		}
		bp.failed[addr] = brokerServerFailure{
			until:  now.Add(cooldown),
			reason: reason,
		}
	}
	if bp.healthyCountLocked(now) < bp.lease.Streams {
		bp.needsRotation = true
	}
	bp.broadcastLocked()
	bp.mu.Unlock()
}

func (bp *brokerPool) markAllocated(addr string) {
	bp.mu.Lock()
	if addr != "" {
		delete(bp.failed, addr)
	}
	bp.authFailed = false
	bp.authError = ""
	bp.mu.Unlock()
}

func (bp *brokerPool) healthyCountLocked(now time.Time) int {
	healthy := 0
	for _, addr := range bp.lease.Servers {
		if f, bad := bp.failed[addr]; !bad || !now.Before(f.until) {
			healthy++
		}
	}
	for _, addr := range bp.lease.BackupServers {
		if f, bad := bp.failed[addr]; !bad || !now.Before(f.until) {
			healthy++
		}
	}
	return healthy
}

// UpdateLease hot-swaps the active broker lease (credentials and relay lists)
// without tearing down live sessions; subsequent allocations and failovers use it.
func (bp *brokerPool) UpdateLease(next BrokerLease) error {
	clean, err := validateBrokerLease(next)
	if err != nil {
		return err
	}
	bp.mu.Lock()
	credsChanged := clean.Username != bp.lease.Username || clean.Credential != bp.lease.Credential
	bp.lease = clean
	if credsChanged {
		bp.failed = make(map[string]brokerServerFailure)
	} else {
		// Keep failures only for servers that are still present; clear newly added ones.
		nextSet := make(map[string]struct{}, len(clean.Servers)+len(clean.BackupServers))
		for _, s := range clean.Servers {
			nextSet[s] = struct{}{}
		}
		for _, s := range clean.BackupServers {
			nextSet[s] = struct{}{}
		}
		for s := range bp.failed {
			if _, ok := nextSet[s]; !ok {
				delete(bp.failed, s)
			}
		}
	}
	bp.authFailed = false
	bp.authError = ""
	bp.needsRotation = false
	bp.broadcastLocked()
	bp.mu.Unlock()
	return nil
}

// Health returns a point-in-time snapshot of lease health.
func (bp *brokerPool) Health() BrokerHealthSnapshot {
	bp.mu.Lock()
	defer bp.mu.Unlock()

	now := bp.currentTime()
	failed := make([]string, 0, len(bp.failed))
	for addr, f := range bp.failed {
		if now.Before(f.until) {
			failed = append(failed, addr)
		}
	}
	sort.Strings(failed)

	needsRotation := bp.needsRotation || bp.authFailed
	if !needsRotation && bp.healthyCountLocked(now) < bp.lease.Streams {
		needsRotation = true
	}
	if !needsRotation && !bp.lease.RefreshAfter.IsZero() && now.After(bp.lease.RefreshAfter) {
		needsRotation = true
	}

	return BrokerHealthSnapshot{
		LeaseID:          bp.lease.LeaseID,
		ActiveRelays:     len(bp.inUse),
		FailedServers:    failed,
		AuthFailed:       bp.authFailed,
		AuthError:        bp.authError,
		NeedsRotation:    needsRotation,
		UsingTCPFallback: bp.UseTCPFallback(),
	}
}

func (bp *brokerPool) statsSummary() (fresh, withCreds, size, distinctRelays int, authErr string) {
	bp.mu.Lock()
	defer bp.mu.Unlock()
	now := bp.currentTime()
	total := len(bp.lease.Servers) + len(bp.lease.BackupServers)
	healthy := bp.healthyCountLocked(now)
	return healthy, total, total, len(bp.inUse), bp.authError
}

func (bp *brokerPool) UseTCPFallback() bool {
	until := bp.udpBlockedUntil.Load()
	return until > 0 && bp.currentTime().UnixNano() < until
}

func (bp *brokerPool) MarkUDPBlocked() {
	bp.udpBlockedUntil.Store(bp.currentTime().Add(brokerUDPBlockedTTL).UnixNano())
}

func (bp *brokerPool) ClearUDPBlocked() {
	bp.udpBlockedUntil.Store(0)
}

func (bp *brokerPool) ResetNetworkState() {
	bp.udpBlockedUntil.Store(0)
	bp.mu.Lock()
	// Clear transient reachability failures on a new physical network.
	for addr, f := range bp.failed {
		if !strings.Contains(f.reason, "486") && !strings.Contains(f.reason, "quota") {
			delete(bp.failed, addr)
		}
	}
	bp.broadcastLocked()
	bp.mu.Unlock()
}

// UpdateBrokerLease hot-updates the proxy's TURN broker lease without tearing
// down existing healthy connections.
func (p *Proxy) UpdateBrokerLease(lease BrokerLease) error {
	if p.brokerPool == nil {
		return errors.New("proxy is not configured with a broker lease")
	}
	return p.brokerPool.UpdateLease(lease)
}

// BrokerHealth returns live TURN broker pool health for rotation decisions.
func (p *Proxy) BrokerHealth() BrokerHealthSnapshot {
	if p.brokerPool == nil {
		return BrokerHealthSnapshot{}
	}
	return p.brokerPool.Health()
}
