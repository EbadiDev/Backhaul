package cmd

import (
	"github.com/musix/backhaul/config"

	"github.com/sirupsen/logrus"
)

const ( // Default values
	defaultToken          = "musix"
	defaultChannelSize    = 2048
	defaultRetryInterval  = 3 // only for client
	defaultConnectionPool = 8
	defaultLogLevel       = "info"
	defaultMuxSession     = 1
	defaultKeepAlive      = 75
	deafultHeartbeat      = 40 // 40 seconds
	defaultDialTimeout    = 10 // 10 seconds
	// related to smux
	defaultMuxVersion       = 1
	defaultMaxFrameSize     = 32768   // 32KB
	defaultMaxReceiveBuffer = 4194304 // 4MB
	defaultMaxStreamBuffer  = 65536   // 256KB
	defaultSnifferLog       = "backhaul.json"
	defaultMuxCon           = 8
	// KCP defaults
	defaultKcpToken        = "kcp_encryption_key_32_bytes_long" // 32 bytes for AES
	defaultKcpDataShards   = 10
	defaultKcpParityShards = 3
	defaultKcpCrypt        = "aes"
	defaultKcpMode         = "fast"
	defaultKcpMTU          = 1350
	defaultKcpSndWnd       = 1024
	defaultKcpRcvWnd       = 1024
	defaultKcpNoDelay      = 1
	defaultKcpInterval     = 10
	defaultKcpResend       = 2
	defaultKcpNoCongestion = 1
)

func applyDefaults(cfg *config.Config) {
	// Token
	if cfg.Server.Token == "" {
		cfg.Server.Token = defaultToken
	}
	if cfg.Client.Token == "" {
		cfg.Client.Token = defaultToken
	}

	// Nodelay default is false if not valid value found

	// Channel size
	if cfg.Server.ChannelSize <= 0 {
		cfg.Server.ChannelSize = defaultChannelSize
	}

	// Loglevel
	if _, err := logrus.ParseLevel(cfg.Client.LogLevel); err != nil {
		cfg.Client.LogLevel = defaultLogLevel
	}

	if _, err := logrus.ParseLevel(cfg.Server.LogLevel); err != nil {
		cfg.Server.LogLevel = defaultLogLevel
	}

	// Retry interval
	if cfg.Client.RetryInterval <= 0 {
		cfg.Client.RetryInterval = defaultRetryInterval
	}

	// Connection pool
	if cfg.Client.ConnectionPool <= 0 {
		cfg.Client.ConnectionPool = defaultConnectionPool
	}

	// Mux Session
	if cfg.Server.MuxSession <= 0 {
		cfg.Server.MuxSession = defaultMuxSession
	}
	if cfg.Client.MuxSession <= 0 {
		cfg.Client.MuxSession = defaultMuxSession
	}

	// PPROF default is false if not valid value found

	// keep alive
	if cfg.Server.Keepalive <= 0 {
		cfg.Server.Keepalive = defaultKeepAlive
	}
	if cfg.Client.Keepalive <= 0 {
		cfg.Client.Keepalive = defaultKeepAlive
	}

	// Mux version
	if cfg.Server.MuxVersion <= 0 || cfg.Server.MuxVersion > 2 {
		cfg.Server.MuxVersion = defaultMuxVersion
	}
	if cfg.Client.MuxVersion <= 0 || cfg.Client.MuxVersion > 2 {
		cfg.Client.MuxVersion = defaultMuxVersion
	}
	// MaxFrameSize
	if cfg.Server.MaxFrameSize <= 0 {
		cfg.Server.MaxFrameSize = defaultMaxFrameSize
	}
	if cfg.Client.MaxFrameSize <= 0 {
		cfg.Client.MaxFrameSize = defaultMaxFrameSize
	}
	// MaxReceiveBuffer
	if cfg.Server.MaxReceiveBuffer <= 0 {
		cfg.Server.MaxReceiveBuffer = defaultMaxReceiveBuffer
	}
	if cfg.Client.MaxReceiveBuffer <= 0 {
		cfg.Client.MaxReceiveBuffer = defaultMaxReceiveBuffer
	}
	// MaxStreamBuffer
	if cfg.Server.MaxStreamBuffer <= 0 {
		cfg.Server.MaxStreamBuffer = defaultMaxStreamBuffer
	}
	if cfg.Client.MaxStreamBuffer <= 0 {
		cfg.Client.MaxStreamBuffer = defaultMaxStreamBuffer
	}
	// WebPort returns 0 if not exists

	// SnifferLog
	if cfg.Server.SnifferLog == "" {
		cfg.Server.SnifferLog = defaultSnifferLog
	}
	if cfg.Client.SnifferLog == "" {
		cfg.Client.SnifferLog = defaultSnifferLog
	}
	// Heartbeat
	if cfg.Server.Heartbeat < 1 { // Minimum accepted interval is 1 second
		cfg.Server.Heartbeat = deafultHeartbeat
	}

	// Timeout
	if cfg.Client.DialTimeout < 1 { // Minimum accepted value is 1 second
		cfg.Client.DialTimeout = defaultDialTimeout
	}

	// Mux concurrancy
	if cfg.Server.MuxCon < 1 {
		cfg.Server.MuxCon = defaultMuxCon
	}

	// KCP parameters
	if cfg.Server.KcpToken == "" {
		cfg.Server.KcpToken = defaultKcpToken
	}
	if cfg.Client.KcpToken == "" {
		cfg.Client.KcpToken = defaultKcpToken
	}
	if cfg.Server.KcpDataShards <= 0 {
		cfg.Server.KcpDataShards = defaultKcpDataShards
	}
	if cfg.Client.KcpDataShards <= 0 {
		cfg.Client.KcpDataShards = defaultKcpDataShards
	}
	if cfg.Server.KcpParityShards <= 0 {
		cfg.Server.KcpParityShards = defaultKcpParityShards
	}
	if cfg.Client.KcpParityShards <= 0 {
		cfg.Client.KcpParityShards = defaultKcpParityShards
	}
	if cfg.Server.KcpCrypt == "" {
		cfg.Server.KcpCrypt = defaultKcpCrypt
	}
	if cfg.Client.KcpCrypt == "" {
		cfg.Client.KcpCrypt = defaultKcpCrypt
	}
	if cfg.Server.KcpMode == "" {
		cfg.Server.KcpMode = defaultKcpMode
	}
	if cfg.Client.KcpMode == "" {
		cfg.Client.KcpMode = defaultKcpMode
	}
	if cfg.Server.KcpMTU <= 0 {
		cfg.Server.KcpMTU = defaultKcpMTU
	}
	if cfg.Client.KcpMTU <= 0 {
		cfg.Client.KcpMTU = defaultKcpMTU
	}
	if cfg.Server.KcpSndWnd <= 0 {
		cfg.Server.KcpSndWnd = defaultKcpSndWnd
	}
	if cfg.Client.KcpSndWnd <= 0 {
		cfg.Client.KcpSndWnd = defaultKcpSndWnd
	}
	if cfg.Server.KcpRcvWnd <= 0 {
		cfg.Server.KcpRcvWnd = defaultKcpRcvWnd
	}
	if cfg.Client.KcpRcvWnd <= 0 {
		cfg.Client.KcpRcvWnd = defaultKcpRcvWnd
	}
	if cfg.Server.KcpNoDelay < 0 {
		cfg.Server.KcpNoDelay = defaultKcpNoDelay
	}
	if cfg.Client.KcpNoDelay < 0 {
		cfg.Client.KcpNoDelay = defaultKcpNoDelay
	}
	if cfg.Server.KcpInterval <= 0 {
		cfg.Server.KcpInterval = defaultKcpInterval
	}
	if cfg.Client.KcpInterval <= 0 {
		cfg.Client.KcpInterval = defaultKcpInterval
	}
	if cfg.Server.KcpResend < 0 {
		cfg.Server.KcpResend = defaultKcpResend
	}
	if cfg.Client.KcpResend < 0 {
		cfg.Client.KcpResend = defaultKcpResend
	}
	if cfg.Server.KcpNoCongestion < 0 {
		cfg.Server.KcpNoCongestion = defaultKcpNoCongestion
	}
	if cfg.Client.KcpNoCongestion < 0 {
		cfg.Client.KcpNoCongestion = defaultKcpNoCongestion
	}
}
