package utils

const (
	SG_HB     byte = iota // for heartbeat
	SG_Chan               // for channel, req a new conn
	SG_Ping               // for ping
	SG_Closed             // for closed channel
	SG_TCP                // TCP Transport ID
	SG_UDP                // UDP Transport ID
	SG_KCP                // KCP Transport ID
	SG_RTT                // For RTT measurment
)
