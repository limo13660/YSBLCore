package statistic

import (
	"io"
	"net"
	syncatomic "sync/atomic"
	"time"

	"github.com/metacubex/mihomo/common/atomic"
	"github.com/metacubex/mihomo/common/buf"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"

	"github.com/gofrs/uuid/v5"
)

type Tracker interface {
	ID() string
	Close() error
	Info() *TrackerInfo
	C.Connection
}

type TrackerInfo struct {
	UUID          uuid.UUID         `json:"id"`
	Metadata      *C.Metadata       `json:"metadata"`
	UploadTotal   atomic.Int64      `json:"upload"`
	DownloadTotal atomic.Int64      `json:"download"`
	Start         time.Time         `json:"start"`
	Timing        *ConnectionTiming `json:"timing,omitempty"`
	Chain         C.Chain           `json:"chains"`
	ProviderChain C.Chain           `json:"providerChains"`
	Rule          string            `json:"rule"`
	RulePayload   string            `json:"rulePayload"`
	end           syncatomic.Pointer[ConnectionEnd]
}

// ConnectionTiming stores the Core timestamps that are useful to the host.
// Offsets are microseconds from Accepted, matching FlClash 0.9.5.
type ConnectionTiming struct {
	Accepted  time.Time `json:"accepted"`
	DnsStart  *int64    `json:"dnsStart,omitempty"`
	DnsEnd    *int64    `json:"dnsEnd,omitempty"`
	Routed    *int64    `json:"routed,omitempty"`
	DialStart *int64    `json:"dialStart,omitempty"`
	Connected *int64    `json:"connected,omitempty"`
	TLS       *int64    `json:"tls,omitempty"`
	DialEnd   *int64    `json:"dialEnd,omitempty"`
	Decrypted *int64    `json:"decrypted,omitempty"`
}

type ConnectionEnd struct {
	Reason  string    `json:"reason"`
	EndedAt time.Time `json:"endedAt"`
	Message string    `json:"message,omitempty"`
}

func (t *ConnectionTiming) Offset(at time.Time) *int64 {
	offset := at.Sub(t.Accepted).Microseconds()
	return &offset
}

// End returns the end record, which is immutable once published.
func (t *TrackerInfo) End() *ConnectionEnd {
	return t.end.Load()
}

func (t *TrackerInfo) markEnded(reason, message string) {
	if t.End() == nil {
		t.end.CompareAndSwap(nil, &ConnectionEnd{
			Reason: reason, EndedAt: time.Now(), Message: message,
		})
	}
}

// CloseTracker records a host-initiated close before the relay can observe it.
func CloseTracker(t Tracker) error {
	t.Info().markEnded("local", "")
	return t.Close()
}

type tcpTracker struct {
	C.Conn `json:"-"`
	*TrackerInfo
	manager *Manager

	pushToManager bool `json:"-"`
	direct        bool `json:"-"`
}

func (tt *tcpTracker) ID() string {
	return tt.UUID.String()
}

func (tt *tcpTracker) Info() *TrackerInfo {
	return tt.TrackerInfo
}

func (tt *tcpTracker) Read(b []byte) (int, error) {
	n, err := tt.Conn.Read(b)
	download := int64(n)
	if tt.pushToManager {
		tt.manager.PushDownloaded(tt.direct, download)
	}
	tt.DownloadTotal.Add(download)
	return n, err
}

func (tt *tcpTracker) ReadBuffer(buffer *buf.Buffer) (err error) {
	err = tt.Conn.ReadBuffer(buffer)
	download := int64(buffer.Len())
	if tt.pushToManager {
		tt.manager.PushDownloaded(tt.direct, download)
	}
	tt.DownloadTotal.Add(download)
	return
}

func (tt *tcpTracker) UnwrapReader() (io.Reader, []N.CountFunc) {
	return tt.Conn, []N.CountFunc{func(download int64) {
		if tt.pushToManager {
			tt.manager.PushDownloaded(tt.direct, download)
		}
		tt.DownloadTotal.Add(download)
	}}
}

func (tt *tcpTracker) Write(b []byte) (int, error) {
	n, err := tt.Conn.Write(b)
	upload := int64(n)
	if tt.pushToManager {
		tt.manager.PushUploaded(tt.direct, upload)
	}
	tt.UploadTotal.Add(upload)
	return n, err
}

func (tt *tcpTracker) WriteBuffer(buffer *buf.Buffer) (err error) {
	upload := int64(buffer.Len())
	err = tt.Conn.WriteBuffer(buffer)
	if tt.pushToManager {
		tt.manager.PushUploaded(tt.direct, upload)
	}
	tt.UploadTotal.Add(upload)
	return
}

func (tt *tcpTracker) UnwrapWriter() (io.Writer, []N.CountFunc) {
	return tt.Conn, []N.CountFunc{func(upload int64) {
		if tt.pushToManager {
			tt.manager.PushUploaded(tt.direct, upload)
		}
		tt.UploadTotal.Add(upload)
	}}
}

func (tt *tcpTracker) Close() error {
	tt.TrackerInfo.markEnded("finished", "")
	tt.manager.Leave(tt)
	return tt.Conn.Close()
}

func (tt *tcpTracker) Upstream() any {
	return tt.Conn
}

func NewTCPTracker(conn C.Conn, manager *Manager, metadata *C.Metadata, rule C.Rule, uploadTotal int64, downloadTotal int64, pushToManager bool) *tcpTracker {
	return NewTCPTrackerWithTiming(conn, manager, metadata, rule, uploadTotal, downloadTotal, pushToManager, nil)
}

func NewTCPTrackerWithTiming(conn C.Conn, manager *Manager, metadata *C.Metadata, rule C.Rule, uploadTotal int64, downloadTotal int64, pushToManager bool, timing *ConnectionTiming) *tcpTracker {
	metadata.RemoteDst = conn.RemoteDestination()

	start := time.Now()
	tt := &tcpTracker{
		Conn:    conn,
		manager: manager,
		TrackerInfo: &TrackerInfo{
			UUID:          utils.NewUUIDV4(),
			Start:         start,
			Timing:        timing,
			Metadata:      metadata,
			Chain:         conn.Chains(),
			ProviderChain: conn.ProviderChains(),
			Rule:          "",
			UploadTotal:   atomic.NewInt64(uploadTotal),
			DownloadTotal: atomic.NewInt64(downloadTotal),
		},
		pushToManager: pushToManager,
		direct:        IsDirect(conn.Chains().Last()),
	}

	if pushToManager {
		if uploadTotal > 0 {
			manager.PushUploaded(tt.direct, uploadTotal)
		}
		if downloadTotal > 0 {
			manager.PushDownloaded(tt.direct, downloadTotal)
		}
	}

	if rule != nil {
		tt.TrackerInfo.Rule = rule.RuleType().String()
		tt.TrackerInfo.RulePayload = rule.Payload()
	}

	manager.Join(tt)
	return tt
}

type udpTracker struct {
	C.PacketConn `json:"-"`
	*TrackerInfo
	manager *Manager

	pushToManager bool `json:"-"`
	direct        bool `json:"-"`
}

func (ut *udpTracker) ID() string {
	return ut.UUID.String()
}

func (ut *udpTracker) Info() *TrackerInfo {
	return ut.TrackerInfo
}

func (ut *udpTracker) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := ut.PacketConn.ReadFrom(b)
	download := int64(n)
	if ut.pushToManager {
		ut.manager.PushDownloaded(ut.direct, download)
	}
	ut.DownloadTotal.Add(download)
	return n, addr, err
}

func (ut *udpTracker) WaitReadFrom() (data []byte, put func(), addr net.Addr, err error) {
	data, put, addr, err = ut.PacketConn.WaitReadFrom()
	download := int64(len(data))
	if ut.pushToManager {
		ut.manager.PushDownloaded(ut.direct, download)
	}
	ut.DownloadTotal.Add(download)
	return
}

func (ut *udpTracker) WriteTo(b []byte, addr net.Addr) (int, error) {
	n, err := ut.PacketConn.WriteTo(b, addr)
	upload := int64(n)
	if ut.pushToManager {
		ut.manager.PushUploaded(ut.direct, upload)
	}
	ut.UploadTotal.Add(upload)
	return n, err
}

func (ut *udpTracker) Close() error {
	return ut.CloseWithReason("finished", "")
}

func (ut *udpTracker) CloseWithReason(reason, message string) error {
	ut.TrackerInfo.markEnded(reason, message)
	ut.manager.Leave(ut)
	return ut.PacketConn.Close()
}

func (ut *udpTracker) Upstream() any {
	return ut.PacketConn
}

func NewUDPTracker(conn C.PacketConn, manager *Manager, metadata *C.Metadata, rule C.Rule, uploadTotal int64, downloadTotal int64, pushToManager bool) *udpTracker {
	return NewUDPTrackerWithTiming(conn, manager, metadata, rule, uploadTotal, downloadTotal, pushToManager, nil)
}

func NewUDPTrackerWithTiming(conn C.PacketConn, manager *Manager, metadata *C.Metadata, rule C.Rule, uploadTotal int64, downloadTotal int64, pushToManager bool, timing *ConnectionTiming) *udpTracker {
	metadata.RemoteDst = conn.RemoteDestination()

	start := time.Now()
	ut := &udpTracker{
		PacketConn: conn,
		manager:    manager,
		TrackerInfo: &TrackerInfo{
			UUID:          utils.NewUUIDV4(),
			Start:         start,
			Timing:        timing,
			Metadata:      metadata,
			Chain:         conn.Chains(),
			ProviderChain: conn.ProviderChains(),
			Rule:          "",
			UploadTotal:   atomic.NewInt64(uploadTotal),
			DownloadTotal: atomic.NewInt64(downloadTotal),
		},
		pushToManager: pushToManager,
		direct:        IsDirect(conn.Chains().Last()),
	}

	if pushToManager {
		if uploadTotal > 0 {
			manager.PushUploaded(ut.direct, uploadTotal)
		}
		if downloadTotal > 0 {
			manager.PushDownloaded(ut.direct, downloadTotal)
		}
	}

	if rule != nil {
		ut.TrackerInfo.Rule = rule.RuleType().String()
		ut.TrackerInfo.RulePayload = rule.Payload()
	}

	manager.Join(ut)
	return ut
}
