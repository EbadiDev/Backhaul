package transport

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/musix/backhaul/internal/utils"
	"github.com/musix/backhaul/internal/web"
	"github.com/sirupsen/logrus"
	"github.com/xtaci/kcp-go/v5"
)

type KcpTransport struct {
	config         *KcpConfig
	parentctx      context.Context
	ctx            context.Context
	cancel         context.CancelFunc
	logger         *logrus.Logger
	tunnelChannel  chan net.Conn
	localChannel   chan LocalTCPConn
	reqNewConnChan chan struct{}
	controlChannel net.Conn
	restartMutex   sync.Mutex
	usageMonitor   *web.Usage
	rtt            int64 
}

type KcpConfig struct {
	BindAddr     string
	Token        string
	KcpToken     string
	SnifferLog   string
	TunnelStatus string
	Ports        []string
	Sniffer      bool
	Heartbeat    time.Duration 
	ChannelSize  int
	WebPort      int
	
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

func NewKCPServer(parentCtx context.Context, config *KcpConfig, logger *logrus.Logger) *KcpTransport {
	
	ctx, cancel := context.WithCancel(parentCtx)

	
	server := &KcpTransport{
		config:         config,
		parentctx:      parentCtx,
		ctx:            ctx,
		cancel:         cancel,
		logger:         logger,
		tunnelChannel:  make(chan net.Conn, config.ChannelSize),
		localChannel:   make(chan LocalTCPConn, config.ChannelSize),
		reqNewConnChan: make(chan struct{}, config.ChannelSize),
		controlChannel: nil, 
		usageMonitor:   web.NewDataStore(fmt.Sprintf(":%v", config.WebPort), ctx, config.SnifferLog, config.Sniffer, &config.TunnelStatus, logger),
		rtt:            0,
	}

	return server
}

func (s *KcpTransport) Start() {
	s.config.TunnelStatus = "Disconnected (KCP)"

	if s.config.WebPort > 0 {
		go s.usageMonitor.Monitor()
	}

	go s.tunnelListener()

	s.channelHandshake()

	if s.controlChannel != nil {
		s.config.TunnelStatus = "Connected (KCP)"

		go s.parsePortMappings()
		go s.channelHandler()

		s.logger.Info("KCP server ready - tunnel connections will be handled")
	}
}

func (s *KcpTransport) Restart() {
	if !s.restartMutex.TryLock() {
		s.logger.Warn("server restart already in progress, skipping restart attempt")
		return
	}
	defer s.restartMutex.Unlock()

	s.logger.Info("restarting server...")

	
	level := s.logger.Level
	s.logger.SetLevel(logrus.FatalLevel)

	if s.cancel != nil {
		s.cancel()
	}

	
	if s.controlChannel != nil {
		s.controlChannel.Close()
	}

	time.Sleep(2 * time.Second)

	ctx, cancel := context.WithCancel(s.parentctx)
	s.ctx = ctx
	s.cancel = cancel

	
	s.tunnelChannel = make(chan net.Conn, s.config.ChannelSize)
	s.localChannel = make(chan LocalTCPConn, s.config.ChannelSize)
	s.reqNewConnChan = make(chan struct{}, s.config.ChannelSize)
	s.usageMonitor = web.NewDataStore(fmt.Sprintf(":%v", s.config.WebPort), ctx, s.config.SnifferLog, s.config.Sniffer, &s.config.TunnelStatus, s.logger)
	s.config.TunnelStatus = ""
	s.controlChannel = nil

	
	s.logger.SetLevel(level)

	go s.Start()
}

func (s *KcpTransport) channelHandshake() {
	listener, err := net.Listen("tcp", s.config.BindAddr)
	if err != nil {
		s.logger.Fatalf("failed to start listener on %s: %v", s.config.BindAddr, err)
		return
	}

	s.logger.Infof("server started successfully, listening on address: %s", listener.Addr().String())

	defer listener.Close()

loop:
	for {
		select {
		case <-s.ctx.Done():
			return
		default:
			conn, err := listener.Accept()
			if err != nil {
				s.logger.Debugf("failed to accept control channel connection on %s: %v", listener.Addr().String(), err)
				continue
			}

			
			if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
				s.logger.Errorf("failed to set read deadline: %v", err)
				conn.Close()
				continue
			}

			msg, transport, err := utils.ReceiveBinaryTransportString(conn)
			if transport != utils.SG_Chan {
				s.logger.Errorf("invalid signal received for channel, Discarding connection")
				conn.Close()
				continue

			} else if err != nil {
				if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
					s.logger.Warn("timeout while waiting for control channel signal")
				} else {
					s.logger.Errorf("failed to receive control channel signal: %v", err)
				}
				conn.Close() 
				continue
			}

			
			conn.SetReadDeadline(time.Time{})

			if msg != s.config.Token {
				s.logger.Warnf("invalid security token received: %s", msg)
				conn.Close()
				continue
			}

			err = utils.SendBinaryTransportString(conn, s.config.Token, utils.SG_Chan)
			if err != nil {
				s.logger.Errorf("failed to send security token: %v", err)
				conn.Close()
				continue
			}

			s.controlChannel = conn

			s.logger.Info("control channel successfully established.")

			break loop
		}
	}
}

func (s *KcpTransport) channelHandler() {
	ticker := time.NewTicker(s.config.Heartbeat)
	defer ticker.Stop()

	
	messageChan := make(chan byte, 1)

	go func() {
		for {
			select {
			case <-s.ctx.Done():
				return
			default:
				message, err := utils.ReceiveBinaryByte(s.controlChannel)
				if err != nil {
					if s.cancel != nil {
						s.logger.Error("failed to read from channel connection. ", err)
						go s.Restart()
					}
					return
				}
				messageChan <- message
			}
		}
	}()

	
	rtt := time.Now()
	err := utils.SendBinaryByte(s.controlChannel, utils.SG_RTT)
	if err != nil {
		s.logger.Error("failed to send RTT signal, attempting to restart server...")
		go s.Restart()
		return
	}

	for {
		select {
		case <-s.ctx.Done():
			_ = utils.SendBinaryByte(s.controlChannel, utils.SG_Closed)
			return

		case <-s.reqNewConnChan:
			err := utils.SendBinaryByte(s.controlChannel, utils.SG_Chan)
			if err != nil {
				s.logger.Error("failed to send request new connection signal. ", err)
				go s.Restart()
				return
			}

		case <-ticker.C:
			err := utils.SendBinaryByte(s.controlChannel, utils.SG_HB)
			if err != nil {
				s.logger.Error("failed to send heartbeat signal")
				go s.Restart()
				return
			}
			s.logger.Trace("heartbeat signal sent successfully")

		case message, ok := <-messageChan:
			if !ok {
				s.logger.Error("channel closed, likely due to an error in TCP read")
				return
			}

			if message == utils.SG_Closed {
				s.logger.Warn("control channel has been closed by the client")
				go s.Restart()
				return

			} else if message == utils.SG_RTT {
				measureRTT := time.Since(rtt)
				s.rtt = measureRTT.Milliseconds()
				s.logger.Infof("Round Trip Time (RTT): %d ms", s.rtt)
			}
		}
	}
}

func (s *KcpTransport) tunnelListener() {
	
	var block kcp.BlockCrypt
	var err error

	
	if s.config.Crypt != "" {
		switch s.config.Crypt {
		case "none":
			block = nil
		case "aes":
			block, err = kcp.NewAESBlockCrypt([]byte(s.config.KcpToken))
			if err != nil {
				s.logger.Fatalf("failed to create AES encryption: %v", err)
				return
			}
		case "tea":
			block, err = kcp.NewTEABlockCrypt([]byte(s.config.KcpToken))
			if err != nil {
				s.logger.Fatalf("failed to create TEA encryption: %v", err)
				return
			}
		case "xor":
			block, err = kcp.NewSimpleXORBlockCrypt([]byte(s.config.KcpToken))
			if err != nil {
				s.logger.Fatalf("failed to create XOR encryption: %v", err)
				return
			}
		default:
			s.logger.Fatalf("unsupported encryption method: %s", s.config.Crypt)
			return
		}
	}

	
	var listener *kcp.Listener
	if s.config.DataShards != 0 && s.config.ParityShards != 0 {
		
		listener, err = kcp.ListenWithOptions(s.config.BindAddr, block, s.config.DataShards, s.config.ParityShards)
	} else {
		
		listener, err = kcp.ListenWithOptions(s.config.BindAddr, block, 0, 0)
	}

	if err != nil {
		s.logger.Fatalf("failed to start KCP listener on %s: %v", s.config.BindAddr, err)
		return
	}

	defer listener.Close()

	s.logger.Infof("KCP tunnel listener started successfully, listening on address: %s", listener.Addr().String())

	go s.acceptTunnelConn(listener)

	<-s.ctx.Done()
}

func (s *KcpTransport) configureKCP(conn *kcp.UDPSession) {
	
	if s.config.SndWnd > 0 || s.config.RcvWnd > 0 {
		conn.SetWindowSize(s.config.SndWnd, s.config.RcvWnd)
	}

	
	if s.config.MTU > 0 {
		conn.SetMtu(s.config.MTU)
	}

	
	conn.SetNoDelay(s.config.NoDelay, s.config.Interval, s.config.Resend, s.config.NoCongestion)

	
	conn.SetStreamMode(true)
}

func (s *KcpTransport) acceptTunnelConn(listener *kcp.Listener) {
	for {
		select {
		case <-s.ctx.Done():
			return
		default:
			conn, err := listener.AcceptKCP()
			if err != nil {
				s.logger.Debugf("failed to accept KCP connection on %s: %v", listener.Addr().String(), err)
				continue
			}

			
			s.configureKCP(conn)

			go s.handleTunnelConn(conn)
		}
	}
}

func (s *KcpTransport) handleTunnelConn(kcpConn *kcp.UDPSession) {
	defer kcpConn.Close()

	
	token, err := utils.ReceiveBinaryString(kcpConn)
	if err != nil {
		s.logger.Errorf("failed to receive token: %v", err)
		return
	}

	if token != s.config.Token {
		s.logger.Warnf("invalid security token received: %s", token)
		return
	}

	s.logger.Debugf("valid token received from %s", kcpConn.RemoteAddr().String())

	
	select {
	case s.tunnelChannel <- kcpConn:
		s.logger.Debugf("accepted tunnel connection from %s", kcpConn.RemoteAddr().String())
	default:
		s.logger.Warn("tunnel channel is full, discarding connection")
		return
	}

	go s.handleLoop()
}

func (s *KcpTransport) handleLoop() {
	for {
		select {
		case <-s.ctx.Done():
			return

		case localConn := <-s.localChannel:
			if time.Now().UnixMilli()-localConn.timeCreated > 5000 {
				s.logger.Debugf("local connection timed out: %d ms", time.Now().UnixMilli()-localConn.timeCreated)
				localConn.conn.Close()
				continue
			}

		loop:
			for {
				select {
				case <-s.ctx.Done():
					return

				case tunnelConn := <-s.tunnelChannel:
					err := utils.SendBinaryTransportString(tunnelConn, localConn.remoteAddr, utils.SG_KCP)
					if err != nil {
						s.logger.Errorf("failed to send remote address: %v", err)
						tunnelConn.Close()
						continue loop
					}

					
					kcpConn, ok := tunnelConn.(*kcp.UDPSession)
					if !ok {
						s.logger.Error("tunnel connection is not a KCP connection")
						tunnelConn.Close()
						continue loop
					}

					go s.handleKCPStream(localConn.conn, kcpConn, localConn.conn.LocalAddr().(*net.TCPAddr).Port)
					break loop

				default:
					time.Sleep(50 * time.Millisecond)
				}
			}
		}
	}
}

func (s *KcpTransport) parsePortMappings() {
	for _, portMapping := range s.config.Ports {
		parts := strings.Split(portMapping, "=")

		var localAddr, remoteAddr string

		
		if len(parts) == 1 {
			localPortOrRange := strings.TrimSpace(parts[0])
			remoteAddr = localPortOrRange 

			
			if strings.Contains(localPortOrRange, "-") {
				rangeParts := strings.Split(localPortOrRange, "-")
				if len(rangeParts) != 2 {
					s.logger.Fatalf("invalid port range format: %s", localPortOrRange)
				}

				
				startPort, err := strconv.Atoi(strings.TrimSpace(rangeParts[0]))
				if err != nil || startPort < 1 || startPort > 65535 {
					s.logger.Fatalf("invalid start port in range: %s", rangeParts[0])
				}

				endPort, err := strconv.Atoi(strings.TrimSpace(rangeParts[1]))
				if err != nil || endPort < 1 || endPort > 65535 || endPort < startPort {
					s.logger.Fatalf("invalid end port in range: %s", rangeParts[1])
				}

				
				for port := startPort; port <= endPort; port++ {
					localAddr = fmt.Sprintf(":%d", port)
					go s.localListener(localAddr, strconv.Itoa(port)) 
					time.Sleep(1 * time.Millisecond)                  
				}
				continue
			} else {
				
				port, err := strconv.Atoi(localPortOrRange)
				if err != nil || port < 1 || port > 65535 {
					s.logger.Fatalf("invalid port format: %s", localPortOrRange)
				}
				localAddr = fmt.Sprintf(":%d", port)
			}
		} else if len(parts) == 2 {
			
			localPortOrRange := strings.TrimSpace(parts[0])
			remoteAddr = strings.TrimSpace(parts[1])

			
			if strings.Contains(localPortOrRange, "-") {
				rangeParts := strings.Split(localPortOrRange, "-")
				if len(rangeParts) != 2 {
					s.logger.Fatalf("invalid port range format: %s", localPortOrRange)
				}

				
				startPort, err := strconv.Atoi(strings.TrimSpace(rangeParts[0]))
				if err != nil || startPort < 1 || startPort > 65535 {
					s.logger.Fatalf("invalid start port in range: %s", rangeParts[0])
				}

				endPort, err := strconv.Atoi(strings.TrimSpace(rangeParts[1]))
				if err != nil || endPort < 1 || endPort > 65535 || endPort < startPort {
					s.logger.Fatalf("invalid end port in range: %s", rangeParts[1])
				}

				
				for port := startPort; port <= endPort; port++ {
					localAddr = fmt.Sprintf(":%d", port)
					go s.localListener(localAddr, remoteAddr)
					time.Sleep(1 * time.Millisecond) 
				}
				continue
			} else {
				
				port, err := strconv.Atoi(localPortOrRange)
				if err == nil && port > 1 && port < 65535 { 
					localAddr = fmt.Sprintf(":%d", port)
				} else {
					localAddr = localPortOrRange 
				}
			}
		} else {
			s.logger.Fatalf("invalid port mapping format: %s", portMapping)
		}
		
		go s.localListener(localAddr, remoteAddr)
	}
}

func (s *KcpTransport) localListener(localAddr string, remoteAddr string) {
	listener, err := net.Listen("tcp", localAddr)
	if err != nil {
		s.logger.Fatalf("failed to listen on %s: %v", localAddr, err)
		return
	}

	defer listener.Close()

	s.logger.Infof("TCP listener started successfully, listening on address: %s", listener.Addr().String())

	go s.acceptLocalConn(listener, remoteAddr)

	<-s.ctx.Done()
}

func (s *KcpTransport) acceptLocalConn(listener net.Listener, remoteAddr string) {
	for {
		select {
		case <-s.ctx.Done():
			return

		default:
			s.logger.Debugf("waiting for accept incoming connection on %s", listener.Addr().String())
			conn, err := listener.Accept()
			if err != nil {
				s.logger.Debugf("failed to accept connection on %s: %v", listener.Addr().String(), err)
				continue
			}

			
			tcpConn, ok := conn.(*net.TCPConn)
			if !ok {
				s.logger.Warnf("discarded non-TCP connection from %s", conn.RemoteAddr().String())
				conn.Close()
				continue
			}

			select {
			case s.localChannel <- LocalTCPConn{conn: conn, remoteAddr: remoteAddr, timeCreated: time.Now().UnixMilli()}:

				select {
				case s.reqNewConnChan <- struct{}{}:
					
				default:
					
					s.logger.Warn("channel is full, cannot request a new connection")
				}

				s.logger.Debugf("accepted incoming TCP connection from %s", tcpConn.RemoteAddr().String())

			default: 
				s.logger.Warnf("channel with listener %s is full, discarding TCP connection from %s", listener.Addr().String(), tcpConn.LocalAddr().String())
				conn.Close()
			}
		}
	}
}

func (s *KcpTransport) handleKCPStream(localConn net.Conn, kcpConn *kcp.UDPSession, port int) {
	defer kcpConn.Close()
	defer localConn.Close()

	done := make(chan struct{}, 2)

	
	go func() {
		defer func() { done <- struct{}{} }()
		defer kcpConn.Close()

		buf := make([]byte, 32*1024)
		for {
			select {
			case <-s.ctx.Done():
				return
			default:
				localConn.SetReadDeadline(time.Now().Add(30 * time.Second))
				n, err := localConn.Read(buf)
				if err != nil {
					if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
						s.logger.Debugf("failed to read from local connection: %v", err)
					}
					return
				}
				localConn.SetReadDeadline(time.Time{})

				if s.config.Sniffer {
					s.usageMonitor.AddOrUpdatePort(port, uint64(n))
				}

				_, err = kcpConn.Write(buf[:n])
				if err != nil {
					s.logger.Debugf("failed to write to KCP stream: %v", err)
					return
				}
			}
		}
	}()

	
	go func() {
		defer func() { done <- struct{}{} }()
		defer localConn.Close()

		buf := make([]byte, 32*1024)
		for {
			select {
			case <-s.ctx.Done():
				return
			default:
				kcpConn.SetReadDeadline(time.Now().Add(30 * time.Second))
				n, err := kcpConn.Read(buf)
				if err != nil {
					s.logger.Debugf("failed to read from KCP stream: %v", err)
					return
				}
				kcpConn.SetReadDeadline(time.Time{})

				if s.config.Sniffer {
					s.usageMonitor.AddOrUpdatePort(port, uint64(n))
				}

				_, err = localConn.Write(buf[:n])
				if err != nil {
					s.logger.Debugf("failed to write to local connection: %v", err)
					return
				}
			}
		}
	}()

	
	<-done
}
