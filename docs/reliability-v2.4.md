# SSH lifecycle delivery reliability

SSH connection stages use a dedicated retention budget and a persistent queue
backoff. A lifecycle capacity refusal does not stop ordinary command evidence
from being delivered. Neither admission limits nor retry scheduling delete
retained evidence.

## Capacity configuration

| Control setting | Default | Meaning |
| --- | ---: | --- |
| `TRAP_SSH_LIFECYCLE_MAX_EVENTS` | 100000 | Global retained SSH lifecycle stage events |
| `TRAP_SSH_LIFECYCLE_MAX_EVENTS_PER_NODE` | 100000 | Retained stage events for one node |
| `TRAP_MAX_EVENTS` | 100000 | Existing ordinary/Agent event limits; does not set lifecycle capacity |

Both lifecycle settings accept 3 through 10000000. The per-node setting must
not exceed the global setting. Set both explicitly when choosing a lower global
limit. These are stage counts, not connection counts: a connection can produce
`connected`, `authenticated`, and `closed` records.

The old per-node formula `MaxEvents / MaxNodes` is removed. Changing the maximum
node inventory or ordinary event capacity no longer changes SSH lifecycle
admission. The default permits a single node to use the dedicated global
budget. It does not reserve a fixed share for every node. For example, a global
budget of 400000 and a per-node budget of 100000 limits one node's consumption
without dividing by unused node slots.

### Upgrading an existing installation

1. Record the current retained global/per-node lifecycle counts, disk headroom,
   retention period, and terminal queue counts. Keep the existing database and
   outbox volumes.
2. If the previous installation customized `TRAP_MAX_EVENTS`, set the two new
   variables explicitly. A prior global lifecycle limit of 500000 is preserved
   by setting `TRAP_SSH_LIFECYCLE_MAX_EVENTS=500000`; choose the per-node budget
   intentionally. Old custom values are not silently inherited as a continuing
   coupling to ordinary events.
3. Restart the control service with its intended limits, then update capture
   services so they can persist server backpressure. Inspect the metrics below
   before increasing exposure.

This change makes no destructive control database migration. Lowering a limit
below the retained count rejects new records until sufficient capacity is
available. It does not trim records to fit. An exact replay of an already stored
event remains idempotently accepted even at/above capacity. The existing
configured retention cleanup still applies independently.

## Persistent retries and queue ordering

The control service returns `503` and `Retry-After: 60` for ordinary or lifecycle
capacity refusal. Capture services interpret `Retry-After` as integer seconds or
an HTTP date. A valid delay is bounded to 1 second through 5 minutes; absent or
invalid values use exponential backoff starting at 1 second and capped at
5 minutes. Each repeated `429` or `503` increases the persisted attempt count.
The applied delay is the greater of the bounded server hint and exponential
backoff, capped at 5 minutes. Actual retries may occur later because of the
normal synchronization interval or other unavailable services.

The outbox records the retry deadline, attempt count, status, and a lane-blocking
flag in the same transaction. The current record keeps its original event ID,
encrypted payload, and insertion time. While the deadline is in the future,
newly captured events cannot bypass that lane's backpressure. Restarting the
capture process preserves the deadline. After expiry, replay resumes in the
original order among eligible records.

Ordinary and lifecycle lanes retain separate spool capacities, each equal to
`TRAP_SPOOL_LIMIT`. The existing scheduler reserves one lifecycle opportunity
per four ordinary opportunities, skips blocked lanes, and bounds each replay
cycle by attempt and elapsed-time budgets. A lifecycle backlog therefore cannot
consume the ordinary spool reservation or prevent ordinary delivery. Policy and
directive refreshes continue before replay on the normal synchronization cycle.

Payload-specific `400`, `409`, `422`, and invalid locally stored envelopes remain
retained with an individual one-minute deferral. Their lane can continue with
other eligible records. Credential/endpoint failures remain retained; `401` and
`403` are not treated as bad payloads or discarded.

The additive `blocks_lane` outbox column and index are migrated transactionally.
Existing payloads, order, and IDs are unchanged. Older binaries can still read
retained rows, but do not honor the new lane-blocking rule after a downgrade.
Do not run old and new capture processes against the same outbox simultaneously.

## Diagnostics

The authenticated control `/metrics` endpoint exposes:

| Metric | Meaning |
| --- | --- |
| `agentharbor_ssh_lifecycle_capacity` | Configured global stage budget |
| `agentharbor_ssh_lifecycle_retained` | Current retained stage count |
| `agentharbor_ssh_lifecycle_remaining` | Nonnegative remaining global admission budget |
| `agentharbor_node_ssh_lifecycle_capacity{node="..."}` | Configured per-node stage budget |
| `agentharbor_node_ssh_lifecycle_retained{node="..."}` | Current retained stages for that node |
| `agentharbor_node_ssh_lifecycle_remaining{node="..."}` | Effective admission headroom, limited by both node and global budgets |
| `agentharbor_ssh_lifecycle_capacity_refusals_total` | Refused requests since control process start, not distinct lost events |

The terminal health file's `queue` object includes `capacity_per_lane`,
`ordinary_remaining`, `lifecycle_remaining`, and `lane_retries` keyed by
`ordinary` or `lifecycle`. Each retry entry contains `retry_at` (Unix seconds),
`status`, and `attempts`. An entry may have an elapsed deadline while waiting for
the next replay; it disappears when its retained record is successfully sent.
The existing deferred counts include both payload deferrals and backpressure,
distinguished by `deferred_by_status` and `lane_retries`.

These limits are finite. An already full local lane still refuses new captures
and increments capture-failure diagnostics; this patch cannot recover evidence
never durably admitted. Persistent retries preserve admitted records, not
unbounded intake during an indefinite outage. Provision retention and disk
capacity for the observed stage rate and alert before either queue fills.

## Regression coverage

Run:

```powershell
go test ./internal/config ./internal/controlclient ./internal/delivery ./internal/sensor ./internal/control
```

The tests cover explicit capacities and rejection of invalid combinations;
global/node saturation and idempotency; real control saturation with ordinary
event progress; raising capacity and draining retained records; lowering
capacity without deleting evidence; bounded numeric/date retry headers;
oversized error pages; persisted `429`/`503` delay across process recreation;
FIFO recovery; and ordinary/lifecycle scheduling fairness. Tests advance a test
clock or a queue deadline to avoid waiting a real minute.

This change does not modify deployment manifests, remote services, retention
policy, public honeypot content, or authentication behavior.
