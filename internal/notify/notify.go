// Package notify delivers sanitized security events with durable state and independent approval.
package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Coff0xc/agentharbor/internal/fernet"
	"github.com/Coff0xc/agentharbor/internal/store"
	"github.com/google/uuid"
)

type Connector struct {
	ID      string  `json:"id"`
	Label   string  `json:"label"`
	URL     string  `json:"url"`
	Status  string  `json:"status"`
	Version int     `json:"version"`
	Created float64 `json:"created"`
	Updated float64 `json:"updated"`
}
type Input struct {
	Label           string `json:"label"`
	URL             string `json:"url"`
	Secret          string `json:"secret"`
	ExpectedVersion int    `json:"expected_version"`
}
type Manager struct {
	Store    *store.Store
	Client   *http.Client
	wrapping string
	mu       sync.Mutex
	now      func() time.Time
}

func New(database *store.Store, allowedCIDRs string) (*Manager, error) {
	wrapping, err := fernet.WrapKey(string(database.AuditKey))
	if err != nil {
		return nil, err
	}
	allowed := []netip.Prefix{}
	for _, raw := range strings.Split(allowedCIDRs, ",") {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			return nil, errors.New("invalid webhook allowed CIDR")
		}
		allowed = append(allowed, prefix)
	}
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	transport := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, TLSHandshakeTimeout: 3 * time.Second, ResponseHeaderTimeout: 5 * time.Second, MaxResponseHeaderBytes: 16 << 10, DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
			if len(addresses) == 0 {
				return nil, errors.New("webhook DNS returned no address")
			}
			for _, ip := range addresses {
				if !AllowedAddress(ip, allowed) {
					return nil, errors.New("webhook destination denied")
				}
			}
			// Dial the validated address directly so DNS cannot change between check and connect.
			return dialer.DialContext(ctx, network, net.JoinHostPort(addresses[0].String(), port))
		}}
	return &Manager{Store: database, wrapping: wrapping, now: time.Now, Client: &http.Client{Transport: transport, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}
func AllowedAddress(ip netip.Addr, allowed []netip.Prefix) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	if ip == netip.MustParseAddr("169.254.169.254") || ip == netip.MustParseAddr("100.100.100.200") {
		return false
	}
	for _, prefix := range allowed {
		if prefix.Contains(ip) {
			return true
		}
	}
	if ip.IsPrivate() {
		return false
	}
	for _, cidr := range []string{"100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001:db8::/32"} {
		if netip.MustParsePrefix(cidr).Contains(ip) {
			return false
		}
	}
	return true
}
func Validate(input Input) error {
	parsed, err := url.Parse(input.URL)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || len(input.URL) > 2048 || strings.ContainsAny(input.URL, "\x00\r\n\t ") {
		return errors.New("webhook requires HTTPS URL without credentials, query or fragment")
	}
	if input.ExpectedVersion < 0 || len(input.Secret) < 32 || len(input.Secret) > 256 || strings.ContainsAny(input.Secret, "\x00\r\n") || len(input.Label) < 1 || len(input.Label) > 64 || !utf8.ValidString(input.Label) || strings.ContainsAny(input.Label, "\x00\r\n") {
		return errors.New("invalid connector settings")
	}
	return nil
}
func (value *Manager) Save(ctx context.Context, id string, input Input) (Connector, error) {
	if _, err := uuid.Parse(id); err != nil {
		return Connector{}, errors.New("invalid connector identity")
	}
	if err := Validate(input); err != nil {
		return Connector{}, err
	}
	vault, err := fernet.ParseKey(value.wrapping)
	if err != nil {
		return Connector{}, err
	}
	secret, err := vault.Encrypt([]byte(input.Secret))
	if err != nil {
		return Connector{}, err
	}
	value.mu.Lock()
	defer value.mu.Unlock()
	now := epoch(value.now())
	result := Connector{ID: id, Label: input.Label, URL: input.URL, Status: "pending_approval", Version: input.ExpectedVersion + 1, Created: now, Updated: now}
	err = value.Store.Write(ctx, func(tx *sql.Tx) error {
		var version int
		err := tx.QueryRowContext(ctx, "SELECT version,created FROM connectors WHERE id=?", id).Scan(&version, &result.Created)
		if errors.Is(err, sql.ErrNoRows) {
			if input.ExpectedVersion != 0 {
				return store.ErrStateConflict
			}
			var count int
			if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM connectors").Scan(&count); err != nil {
				return err
			}
			if count >= 20 {
				return store.ErrOperationCapacity
			}
		} else if err != nil {
			return err
		} else if version != input.ExpectedVersion {
			return store.ErrStateConflict
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO connectors(id,label,url,secret,status,version,created,updated) VALUES(?,?,?,?,'pending_approval',?,?,?)
 ON CONFLICT(id) DO UPDATE SET label=excluded.label,url=excluded.url,secret=excluded.secret,status='pending_approval',version=excluded.version,updated=excluded.updated`, id, input.Label, input.URL, secret, result.Version, result.Created, now); err != nil {
			return err
		}
		// Old deliveries must never move to a newly edited destination.
		if _, err := tx.ExecContext(ctx, `UPDATE notification_deliveries SET status='retraction_failed',updated=? WHERE id IN
 (SELECT retraction_of FROM notification_deliveries WHERE connector_id=? AND retraction_of<>'' AND status IN ('pending','sending','dead_letter','replay_approval'))`, now, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE notification_deliveries SET status='canceled',updated=? WHERE connector_id=? AND status IN ('pending','sending','dead_letter','replay_approval')", now, id); err != nil {
			return err
		}
		return value.Store.Audit(ctx, tx, "connector_submitted", map[string]any{"connector_id": id, "version": result.Version})
	})
	return result, err
}
func (value *Manager) List(ctx context.Context) ([]Connector, error) {
	rows, err := value.Store.DB.QueryContext(ctx, "SELECT id,label,url,status,version,created,updated FROM connectors ORDER BY created DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []Connector{}
	for rows.Next() {
		var item Connector
		if err := rows.Scan(&item.ID, &item.Label, &item.URL, &item.Status, &item.Version, &item.Created, &item.Updated); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}
func (value *Manager) Transition(ctx context.Context, id, action string, expected int) error {
	value.mu.Lock()
	defer value.mu.Unlock()
	return value.Store.Write(ctx, func(tx *sql.Tx) error {
		var version int
		var status string
		if err := tx.QueryRowContext(ctx, "SELECT version,status FROM connectors WHERE id=?", id).Scan(&version, &status); errors.Is(err, sql.ErrNoRows) {
			return store.ErrOperationMissing
		} else if err != nil {
			return err
		}
		if version != expected {
			return store.ErrStateConflict
		}
		next := ""
		switch action {
		case "approve":
			if status != "pending_approval" {
				return store.ErrStateConflict
			}
			next = "active"
		case "reject":
			if status != "pending_approval" {
				return store.ErrStateConflict
			}
			next = "rejected"
		case "revoke":
			next = "revoked"
		default:
			return errors.New("invalid connector transition")
		}
		if _, err := tx.ExecContext(ctx, "UPDATE connectors SET status=?,version=version+1,updated=? WHERE id=?", next, epoch(value.now()), id); err != nil {
			return err
		}
		if next != "active" {
			if _, err := tx.ExecContext(ctx, `UPDATE notification_deliveries SET status='retraction_failed',updated=? WHERE id IN
 (SELECT retraction_of FROM notification_deliveries WHERE connector_id=? AND retraction_of<>'' AND status IN ('pending','sending','dead_letter','replay_approval'))`, epoch(value.now()), id); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, "UPDATE notification_deliveries SET status='canceled',updated=? WHERE connector_id=? AND status IN ('pending','sending','dead_letter','replay_approval')", epoch(value.now()), id); err != nil {
				return err
			}
		}
		return value.Store.Audit(ctx, tx, "connector_"+action, map[string]any{"connector_id": id, "version": version + 1})
	})
}
func (value *Manager) Start(ctx context.Context) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := value.Dispatch(ctx); err != nil {
					slog.Error("notification_dispatch_failed", "component", "notifications", "error_class", "storage")
				}
			}
		}
	}()
	return done
}
func (value *Manager) Close() { value.Client.CloseIdleConnections() }

type Delivery struct {
	ID               string  `json:"id"`
	ConnectorID      string  `json:"connector_id"`
	EventID          string  `json:"event_id"`
	Status           string  `json:"status"`
	Attempts         int     `json:"attempts"`
	ErrorClass       string  `json:"error_class"`
	NextAttempt      float64 `json:"next_attempt"`
	Updated          float64 `json:"updated"`
	ConnectorVersion int     `json:"connector_version"`
	RetractionOf     string  `json:"retraction_of,omitempty"`
}

func (value *Manager) Deliveries(ctx context.Context, statusFilter ...string) ([]Delivery, error) {
	filter := ""
	if len(statusFilter) > 0 {
		filter = statusFilter[0]
	}
	rows, err := value.Store.DB.QueryContext(ctx, "SELECT id,connector_id,event_id,status,attempts,error_class,next_attempt,updated,connector_version,retraction_of FROM notification_deliveries WHERE (?='' OR status=?) ORDER BY updated DESC,id LIMIT 200", filter, filter)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []Delivery{}
	for rows.Next() {
		var item Delivery
		if err := rows.Scan(&item.ID, &item.ConnectorID, &item.EventID, &item.Status, &item.Attempts, &item.ErrorClass, &item.NextAttempt, &item.Updated, &item.ConnectorVersion, &item.RetractionOf); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}
func (value *Manager) Dispatch(ctx context.Context) error {
	value.mu.Lock()
	defer value.mu.Unlock()
	{
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var id, connector, event, payload, endpoint, sealed, retractionOf string
		leaseToken := uuid.NewString()
		var attempts int
		now := epoch(value.now())
		err := value.Store.Write(ctx, func(tx *sql.Tx) error {
			err := tx.QueryRowContext(ctx, `SELECT d.id,d.connector_id,d.event_id,e.payload,c.url,c.secret,d.attempts,d.retraction_of FROM notification_deliveries d JOIN connectors c ON c.id=d.connector_id JOIN notification_events e ON e.id=d.event_id
 WHERE c.status='active' AND c.version=d.connector_version AND ((d.status='pending' AND d.next_attempt<=?) OR (d.status='sending' AND d.lease_until<=?)) ORDER BY d.next_attempt LIMIT 1`, now, now).Scan(&id, &connector, &event, &payload, &endpoint, &sealed, &attempts, &retractionOf)
			if err != nil {
				return err
			}
			if attempts >= 8 {
				_, err := tx.ExecContext(ctx, "UPDATE notification_deliveries SET status='dead_letter',lease_until=0,lease_token='',error_class='attempts_exhausted',updated=? WHERE id=?", now, id)
				if err == nil && retractionOf != "" {
					_, err = tx.ExecContext(ctx, "UPDATE notification_deliveries SET status='retraction_failed',updated=? WHERE id=?", now, retractionOf)
				}
				return err
			}
			_, err = tx.ExecContext(ctx, "UPDATE notification_deliveries SET status='sending',attempts=attempts+1,lease_until=?,lease_token=?,updated=? WHERE id=?", now+30, leaseToken, now, id)
			return err
		})
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if attempts >= 8 {
			return nil
		}
		vault, err := fernet.ParseKey(value.wrapping)
		if err != nil {
			return err
		}
		key, err := vault.Decrypt(sealed)
		code := 0
		errorClass := "key_unavailable"
		retryAfter := 0
		if err == nil {
			request, requestErr := http.NewRequestWithContext(ctx, "POST", endpoint, bytes.NewBufferString(payload))
			if requestErr != nil {
				return requestErr
			}
			timestamp := strconv.FormatInt(value.now().Unix(), 10)
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Idempotency-Key", id)
			request.Header.Set("X-AgentHarbor-Event-ID", event)
			request.Header.Set("X-AgentHarbor-Timestamp", timestamp)
			request.Header.Set("X-AgentHarbor-Signature", "sha256="+Signature(key, timestamp, id, []byte(payload)))
			response, sendErr := value.Client.Do(request)
			errorClass = "transport"
			if sendErr == nil {
				code = response.StatusCode
				retryAfter = retryDelay(response.Header.Get("Retry-After"), value.now())
				_, readErr := io.Copy(io.Discard, io.LimitReader(response.Body, 4097))
				closeErr := response.Body.Close()
				if readErr != nil || closeErr != nil {
					code = 0
					errorClass = "response_read"
				} else {
					errorClass = fmt.Sprintf("http_%d", code)
				}
			}
		}
		for i := range key {
			key[i] = 0
		}
		status := "pending"
		next := epoch(value.now()) + float64(uint64(1)<<uint(attempts+1))*5
		if retryAfter > 0 {
			if retryAfter > 3600 {
				retryAfter = 3600
			}
			if now+float64(retryAfter) > next {
				next = now + float64(retryAfter)
			}
		}
		if code >= 200 && code < 300 {
			status = "delivered"
			errorClass = ""
		} else if attempts+1 >= 8 || (code >= 300 && code < 500 && code != 408 && code != 429) {
			status = "dead_letter"
		}
		err = value.Store.Write(ctx, func(tx *sql.Tx) error {
			result, err := tx.ExecContext(ctx, "UPDATE notification_deliveries SET status=?,next_attempt=?,lease_until=0,lease_token='',error_class=?,updated=? WHERE id=? AND status='sending' AND lease_token=?", status, next, errorClass, epoch(value.now()), id, leaseToken)
			if err != nil {
				return err
			}
			changed, err := result.RowsAffected()
			if err != nil {
				return err
			}
			if changed == 0 {
				return nil
			}
			if retractionOf != "" && (status == "delivered" || status == "dead_letter") {
				originalStatus := "retracted"
				if status == "dead_letter" {
					originalStatus = "retraction_failed"
				}
				if _, err := tx.ExecContext(ctx, "UPDATE notification_deliveries SET status=?,updated=? WHERE id=?", originalStatus, epoch(value.now()), retractionOf); err != nil {
					return err
				}
			}
			return value.Store.Audit(ctx, tx, "notification_attempt", map[string]any{"delivery_id": id, "status": status, "attempt": attempts + 1, "error_class": errorClass})
		})
		if err != nil {
			return err
		}
	}
	return nil
}
func Signature(key []byte, timestamp, id string, payload []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(timestamp + "." + id + "."))
	mac.Write(payload)
	return hex.EncodeToString(mac.Sum(nil))
}
func (value *Manager) ChangeDelivery(ctx context.Context, id, action string, approve bool) error {
	value.mu.Lock()
	defer value.mu.Unlock()
	return value.Store.Write(ctx, func(tx *sql.Tx) error {
		var status, connector, event, retractionOf string
		var version, attempts int
		if err := tx.QueryRowContext(ctx, "SELECT status,connector_id,event_id,connector_version,attempts,retraction_of FROM notification_deliveries WHERE id=?", id).Scan(&status, &connector, &event, &version, &attempts, &retractionOf); errors.Is(err, sql.ErrNoRows) {
			return store.ErrOperationMissing
		} else if err != nil {
			return err
		}
		now := epoch(value.now())
		next := ""
		switch action {
		case "replay":
			if approve {
				if status != "replay_approval" {
					return store.ErrStateConflict
				}
				var active int
				if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM connectors WHERE id=? AND version=? AND status='active'", connector, version).Scan(&active); err != nil {
					return err
				}
				if active != 1 {
					return store.ErrStateConflict
				}
				next = "pending"
				attempts = 0
				if retractionOf != "" {
					if _, err := tx.ExecContext(ctx, "UPDATE notification_deliveries SET status='retraction_pending',updated=? WHERE id=?", now, retractionOf); err != nil {
						return err
					}
				}
			} else {
				if status != "dead_letter" {
					return store.ErrStateConflict
				}
				next = "replay_approval"
			}
		case "reject":
			if !approve || status != "replay_approval" {
				return store.ErrStateConflict
			}
			next = "dead_letter"
		case "cancel":
			if approve {
				return errors.New("cancel is an operator action")
			}
			if retractionOf != "" {
				return store.ErrStateConflict
			}
			if status == "canceled" || status == "retraction_pending" || status == "retracted" || status == "retraction_failed" {
				return nil
			}
			next = "canceled"
			// An attempted delivery can already exist at the receiver even if its
			// response was lost. Always retract it using the original idempotency key.
			if attempts > 0 || status == "delivered" {
				var active int
				if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM connectors WHERE id=? AND version=? AND status='active'", connector, version).Scan(&active); err != nil {
					return err
				}
				if active != 1 {
					return store.ErrStateConflict
				}
				retractionID := "retract:" + id
				payload, err := json.Marshal(map[string]any{"schema_version": 1, "id": retractionID, "type": "event.retracted", "created": now, "data": map[string]any{"original_event_id": event, "original_delivery_id": id}})
				if err != nil {
					return err
				}
				var count int
				if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM notification_deliveries WHERE status NOT IN ('delivered','canceled','retracted')").Scan(&count); err != nil {
					return err
				}
				if count >= 100000 {
					return store.ErrOperationCapacity
				}
				if _, err := tx.ExecContext(ctx, "INSERT INTO notification_events(id,kind,payload,created) VALUES(?,'event.retracted',?,?)", retractionID, string(payload), now); err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, `INSERT INTO notification_deliveries(id,connector_id,event_id,status,next_attempt,created,updated,connector_version,retraction_of)
 VALUES(?,?,?,'pending',?,?,?,?,?)`, connector+":"+retractionID, connector, retractionID, now, now, now, version, id); err != nil {
					return err
				}
				next = "retraction_pending"
			}
		default:
			return errors.New("invalid delivery transition")
		}
		if _, err := tx.ExecContext(ctx, "UPDATE notification_deliveries SET status=?,attempts=?,lease_until=0,lease_token='',next_attempt=?,updated=? WHERE id=?", next, attempts, now, now, id); err != nil {
			return err
		}
		return value.Store.Audit(ctx, tx, "notification_"+action, map[string]any{"delivery_id": id, "approved": approve, "status": next})
	})
}

func retryDelay(raw string, now time.Time) int {
	if seconds, err := strconv.Atoi(raw); err == nil {
		return max(0, min(seconds, 3600))
	}
	if date, err := http.ParseTime(raw); err == nil {
		return max(0, min(int(date.Sub(now).Seconds()), 3600))
	}
	return 0
}
func epoch(t time.Time) float64 { return float64(t.UnixNano()) / 1e9 }
func (value *Manager) Metrics(ctx context.Context) (map[string]int, error) {
	rows, err := value.Store.DB.QueryContext(ctx, "SELECT status,COUNT(*) FROM notification_deliveries GROUP BY status")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := map[string]int{}
	for rows.Next() {
		var status string
		var count int
		if err := rows.Scan(&status, &count); err != nil {
			return nil, err
		}
		result[status] = count
	}
	return result, rows.Err()
}
