package transport

import (
	"context"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/musix/backhaul/internal/utils"
	"github.com/musix/backhaul/internal/utils/network"
	"github.com/musix/backhaul/internal/web"
	"github.com/sirupsen/logrus"
	"github.com/xtaci/kcp-go/v5"
)

type KcpTransport struct {
	config          *KcpConfig
	parentctx       context.Context
	ctx             context.Context
	cancel          context.CancelFunc
	logger          *logrus.Logger
	controlChannel  net.Conn
	usageMonitor    *web.Usage
	restartMutex    sync.Mutex
	poolConnections int32
	loadConnections int32
	controlFlow     chan struct{}
}

type KcpConfig struct {
	RemoteAddr     string
	Token          string
	KcpToken       string
	SnifferLog     string
	TunnelStatus   string
	RetryInterval  time.Duration
	DialTimeOut    time.Duration
	ConnPoolSize   int
	WebPort        int
	Sniffer        bool
	AggressivePool bool
	
	DataShards   int
	ParityShards int
	Crypt        string
	Mode         string
	MTU          int
	SndWnd       int
	RcvWnd       int
	NoDelay      int
	Interval     int
	Resend       int
	NoCongestion int
}

func NewKCPClient(parentCtx context.Context, config *KcpConfig, logger *logrus.Logger) *KcpTransport {
	
	ctx, cancel := context.WithCancel(parentCtx)

	
	client := &KcpTransport{
		config:          config,
		parentctx:       parentCtx,
		ctx:             ctx,
		cancel:          cancel,
		logger:          logger,
		controlChannel:  nil, 
		usageMonitor:    web.NewDataStore(fmt.Sprintf(":%v", config.WebPort), ctx, config.SnifferLog, config.Sniffer, &config.TunnelStatus, logger),
		poolConnections: 0,
		loadConnections: 0,
		controlFlow:     make(chan struct{}, 100),
	}

	return client
}

func (c *KcpTransport) Start() {
	if c.config.WebPort > 0 {
		go c.usageMonitor.Monitor()
	}

	c.config.TunnelStatus = "Disconnected (KCP)"

	go c.channelDialer()
}

func (c *KcpTransport) Restart() {
	if !c.restartMutex.TryLock() {
		c.logger.Warn("client is already restarting")
		return
	}
	defer c.restartMutex.Unlock()

	c.logger.Info("restarting client...")

	
	level := c.logger.Level
	c.logger.SetLevel(logrus.FatalLevel)

	if c.cancel != nil {
		c.cancel()
	}

	
	if c.controlChannel != nil {
		c.controlChannel.Close()
	}

	time.Sleep(2 * time.Second)

	ctx, cancel := context.WithCancel(c.parentctx)
	c.ctx = ctx
	c.cancel = cancel

	
	c.controlChannel = nil
	c.usageMonitor = web.NewDataStore(fmt.Sprintf(":%v", c.config.WebPort), ctx, c.config.SnifferLog, c.config.Sniffer, &c.config.TunnelStatus, c.logger)
	c.config.TunnelStatus = ""
	c.poolConnections = 0
	c.loadConnections = 0
	c.controlFlow = make(chan struct{}, 100)

	
	c.logger.SetLevel(level)

	go c.Start()
}

func (c *KcpTransport) channelDialer() {
	c.logger.Info("attempting to establish a new control channel connection...")

	for {
		select {
		case <-c.ctx.Done():
			return
		default:
			
			var block kcp.BlockCrypt
			var err error

			
			if c.config.Crypt != "" {
				switch c.config.Crypt {
				case "none":
					block = nil
				case "aes":
					block, err = kcp.NewAESBlockCrypt([]byte(c.config.KcpToken))
					if err != nil {
						c.logger.Errorf("failed to create AES encryption: %v", err)
						time.Sleep(c.config.RetryInterval)
						continue
					}
				case "tea":
					block, err = kcp.NewTEABlockCrypt([]byte(c.config.KcpToken))
					if err != nil {
						c.logger.Errorf("failed to create TEA encryption: %v", err)
						time.Sleep(c.config.RetryInterval)
						continue
					}
				case "xor":
					block, err = kcp.NewSimpleXORBlockCrypt([]byte(c.config.KcpToken))
					if err != nil {
						c.logger.Errorf("failed to create XOR encryption: %v", err)
						time.Sleep(c.config.RetryInterval)
						continue
					}
				default:
					c.logger.Errorf("unsupported encryption method: %s", c.config.Crypt)
					time.Sleep(c.config.RetryInterval)
					continue
				}
			}

			
			var kcpConn *kcp.UDPSession
			if c.config.DataShards != 0 && c.config.ParityShards != 0 {
				
				kcpConn, err = kcp.DialWithOptions(c.config.RemoteAddr, block, c.config.DataShards, c.config.ParityShards)
			} else {
				
				kcpConn, err = kcp.DialWithOptions(c.config.RemoteAddr, block, 0, 0)
			}

			if err != nil {
				c.logger.Errorf("channel dialer: %v", err)
				time.Sleep(c.config.RetryInterval)
				continue
			}

			
			c.configureKCP(kcpConn)

			
			err = utils.SendBinaryTransportString(kcpConn, c.config.Token, utils.SG_Chan)
			if err != nil {
				c.logger.Errorf("failed to send security token: %v", err)
				kcpConn.Close()
				continue
			}

			
			if err := kcpConn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
				c.logger.Errorf("failed to set read deadline: %v", err)
				kcpConn.Close()
				continue
			}

			
			message, _, err := utils.ReceiveBinaryTransportString(kcpConn)
			if err != nil {
				if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
					c.logger.Warn("timeout while waiting for control channel response")
				} else {
					c.logger.Errorf("failed to receive control channel response: %v", err)
				}
				kcpConn.Close() 
				time.Sleep(c.config.RetryInterval)
				continue
			}
			
			kcpConn.SetReadDeadline(time.Time{})

			if message == c.config.Token {
				c.controlChannel = kcpConn
				c.logger.Info("control channel established successfully")

				c.config.TunnelStatus = "Connected (KCP)"

				go c.poolMaintainer()
				go c.channelHandler()

				return

			} else {
				c.logger.Errorf("invalid token received. Expected: %s, Received: %s. Retrying...", c.config.Token, message)
				kcpConn.Close() 
				time.Sleep(c.config.RetryInterval)
				continue
			}
		}
	}
}

func (c *KcpTransport) configureKCP(conn *kcp.UDPSession) {
	
	if c.config.SndWnd > 0 || c.config.RcvWnd > 0 {
		conn.SetWindowSize(c.config.SndWnd, c.config.RcvWnd)
	}

	
	if c.config.MTU > 0 {
		conn.SetMtu(c.config.MTU)
	}

	
	conn.SetNoDelay(c.config.NoDelay, c.config.Interval, c.config.Resend, c.config.NoCongestion)

	
	conn.SetStreamMode(true)
}

func (c *KcpTransport) poolMaintainer() {
	for i := 0; i < c.config.ConnPoolSize; i++ { 
		go c.tunnelDialer()
	}

	
	a := 4
	b := 5
	x := 3
	y := 4.0

	if c.config.AggressivePool {
		c.logger.Info("aggressive pool management enabled")
		a = 1
		b = 2
		x = 0
		y = 0.75
	}

	tickerPool := time.NewTicker(time.Second * 1)
	defer tickerPool.Stop()

	tickerLoad := time.NewTicker(time.Second * 10)
	defer tickerLoad.Stop()

	newPoolSize := c.config.ConnPoolSize 
	var poolConnectionsSum int32 = 0

	for {
		select {
		case <-c.ctx.Done():
			return

		case <-tickerPool.C:
			
			atomic.AddInt32(&poolConnectionsSum, atomic.LoadInt32(&c.poolConnections))

		case <-tickerLoad.C:
			
			loadConnections := (int(atomic.LoadInt32(&c.loadConnections)) + 9) / 10 
			atomic.StoreInt32(&c.loadConnections, 0)                                

			
			poolConnectionsAvg := (int(atomic.LoadInt32(&poolConnectionsSum)) + 9) / 10 
			atomic.StoreInt32(&poolConnectionsSum, 0)                                   

			
			if (loadConnections + a) > poolConnectionsAvg*b {
				c.logger.Debugf("increasing pool size: %d -> %d, avg pool conn: %d, avg load conn: %d", newPoolSize, newPoolSize+1, poolConnectionsAvg, loadConnections)
				newPoolSize++

				
				go c.tunnelDialer()
			} else if float64(loadConnections+x) < float64(poolConnectionsAvg)*y && newPoolSize > c.config.ConnPoolSize {
				c.logger.Debugf("decreasing pool size: %d -> %d, avg pool conn: %d, avg load conn: %d", newPoolSize, newPoolSize-1, poolConnectionsAvg, loadConnections)
				newPoolSize--

				
				c.controlFlow <- struct{}{}
			}
		}
	}
}

func (c *KcpTransport) channelHandler() {
	msgChan := make(chan byte, 1000)

	
	go func() {
		for {
			select {
			case <-c.ctx.Done():
				return
			default:
				msg, err := utils.ReceiveBinaryByte(c.controlChannel)
				if err != nil {
					if c.cancel != nil {
						c.logger.Error("failed to read from control channel. ", err)
						go c.Restart()
					}
					return
				}
				msgChan <- msg
			}
		}
	}()

	
	for {
		select {
		case <-c.ctx.Done():
			_ = utils.SendBinaryByte(c.controlChannel, utils.SG_Closed)
			return

		case msg := <-msgChan:
			switch msg {
			case utils.SG_Chan:
				atomic.AddInt32(&c.loadConnections, 1)

				select {
				case <-c.controlFlow: 

				default:
					c.logger.Debug("channel signal received, initiating tunnel dialer")
					go c.tunnelDialer()
				}

			case utils.SG_HB:
				c.logger.Debug("heartbeat signal received successfully")

			case utils.SG_Closed:
				c.logger.Warn("control channel has been closed by the server")
				go c.Restart()
				return

			case utils.SG_RTT:
				err := utils.SendBinaryByte(c.controlChannel, utils.SG_RTT)
				if err != nil {
					c.logger.Error("failed to send RTT signal, restarting client: ", err)
					go c.Restart()
					return
				}

			default:
				c.logger.Errorf("unexpected response from channel: %v.", msg)
				go c.Restart()
				return
			}
		}
	}
}

func (c *KcpTransport) tunnelDialer() {
	c.logger.Debugf("initiating new KCP connection to tunnel server at %s", c.config.RemoteAddr)

	
	var block kcp.BlockCrypt
	var err error

	
	if c.config.Crypt != "" {
		switch c.config.Crypt {
		case "none":
			block = nil
		case "aes":
			block, err = kcp.NewAESBlockCrypt([]byte(c.config.KcpToken))
			if err != nil {
				c.logger.Errorf("failed to create AES encryption: %v", err)
				return
			}
		case "tea":
			block, err = kcp.NewTEABlockCrypt([]byte(c.config.KcpToken))
			if err != nil {
				c.logger.Errorf("failed to create TEA encryption: %v", err)
				return
			}
		case "xor":
			block, err = kcp.NewSimpleXORBlockCrypt([]byte(c.config.KcpToken))
			if err != nil {
				c.logger.Errorf("failed to create XOR encryption: %v", err)
				return
			}
		default:
			c.logger.Errorf("unsupported encryption method: %s", c.config.Crypt)
			return
		}
	}

	
	var kcpConn *kcp.UDPSession
	if c.config.DataShards != 0 && c.config.ParityShards != 0 {
		
		kcpConn, err = kcp.DialWithOptions(c.config.RemoteAddr, block, c.config.DataShards, c.config.ParityShards)
	} else {
		
		kcpConn, err = kcp.DialWithOptions(c.config.RemoteAddr, block, 0, 0)
	}

	if err != nil {
		c.logger.Error("failed to connect to server:", err)
		return
	}

	defer kcpConn.Close()

	
	c.configureKCP(kcpConn)

	done := make(chan struct{})

	
	go func() {
		c.handleTunnelConn(kcpConn)
		close(done) 
	}()

	
	select {
	case <-done:
	case <-c.ctx.Done():
	}
}

func (c *KcpTransport) handleTunnelConn(kcpConn *kcp.UDPSession) {
	
	err := utils.SendBinaryString(kcpConn, c.config.Token)
	if err != nil {
		c.logger.Error("failed to send token:", err)
		return
	}

	
	atomic.AddInt32(&c.poolConnections, 1)

	for {
		
		remoteAddr, transport, err := utils.ReceiveBinaryTransportString(kcpConn)

		
		atomic.AddInt32(&c.poolConnections, -1)

		if err != nil {
			c.logger.Error("failed to receive response from server:", err)
			return
		}

		
		if len(remoteAddr) == 0 && transport == utils.SG_Ping {
			c.logger.Tracef("ping signal received for %s", kcpConn.LocalAddr().String())
			atomic.AddInt32(&c.poolConnections, 1) 
			continue
		}

		port, resolvedAddr, err := network.ResolveRemoteAddr(remoteAddr)
		if err != nil {
			c.logger.Error("failed to find remote address:", err)
			return
		}

		switch transport {
		case utils.SG_TCP:
			c.localDialer(resolvedAddr, port, kcpConn)
		case utils.SG_UDP:
			c.logger.Debug("UDP over KCP not yet implemented")
		case utils.SG_KCP:
			c.localDialer(resolvedAddr, port, kcpConn)
		default:
			c.logger.Error("undefined transport. close the connection.")
		}

		break
	}
}

func (c *KcpTransport) localDialer(remoteAddr string, port int, kcpConn *kcp.UDPSession) {
	localConn, err := net.DialTimeout("tcp", remoteAddr, c.config.DialTimeOut)
	if err != nil {
		c.logger.Errorf("failed to dial local address %s: %v", remoteAddr, err)
		return
	}

	defer localConn.Close()

	done := make(chan struct{}, 2)
	c.logger.Debugf("start to copy from tunnel %s to local %s", kcpConn.LocalAddr(), remoteAddr)

	
	go func() {
		defer func() { done <- struct{}{} }()
		buf := make([]byte, 32*1024)
		for {
			select {
			case <-c.ctx.Done():
				return
			default:
				kcpConn.SetReadDeadline(time.Now().Add(30 * time.Second))
				n, err := kcpConn.Read(buf)
				if err != nil {
					if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
						c.logger.Debugf("failed to read from KCP connection: %v", err)
					}
					return
				}
				kcpConn.SetReadDeadline(time.Time{})

				if c.config.Sniffer {
					c.usageMonitor.AddOrUpdatePort(port, uint64(n))
				}

				_, err = localConn.Write(buf[:n])
				if err != nil {
					c.logger.Debugf("failed to write to local connection: %v", err)
					return
				}
			}
		}
	}()

	
	go func() {
		defer func() { done <- struct{}{} }()
		buf := make([]byte, 32*1024)
		for {
			select {
			case <-c.ctx.Done():
				return
			default:
				localConn.SetReadDeadline(time.Now().Add(30 * time.Second))
				n, err := localConn.Read(buf)
				if err != nil {
					if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
						c.logger.Debugf("failed to read from local connection: %v", err)
					}
					return
				}
				localConn.SetReadDeadline(time.Time{})

				if c.config.Sniffer {
					c.usageMonitor.AddOrUpdatePort(port, uint64(n))
				}

				_, err = kcpConn.Write(buf[:n])
				if err != nil {
					c.logger.Debugf("failed to write to KCP connection: %v", err)
					return
				}
			}
		}
	}()

	
	<-done
}
