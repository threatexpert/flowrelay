package socks5

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultConnectTimeout   = 5 * time.Second
	DefaultHandshakeTimeout = 21 * time.Second
)

// Client is immutable and can be shared by concurrent flows. The caller owns
// each successful connection. Canceling a dial context after success does not
// tear down an established TCP connection or UDP association.
type Client struct {
	endpoint, username, password string
	connect, handshake           time.Duration
}

// New accepts host:port or socks5://[user:password@]host:port.
func New(address string) (*Client, error) {
	return NewWithTimeouts(address, 0, 0)
}

// NewWithTimeouts applies independent proxy-connect and command-handshake
// budgets. Zero selects the default. A caller deadline overrides both.
func NewWithTimeouts(address string, connect, handshake time.Duration) (*Client, error) {
	if connect < 0 || handshake < 0 {
		return nil, errors.New("socks5: negative timeout")
	}
	if connect == 0 {
		connect = DefaultConnectTimeout
	}
	if handshake == 0 {
		handshake = DefaultHandshakeTimeout
	}
	address = strings.TrimSpace(address)
	if !strings.Contains(address, "://") {
		address = "socks5://" + address
	}
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "socks5" || u.Path != "" || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || strings.Contains(address, "#") {
		return nil, errors.New("socks5: expected a SOCKS5 host:port without path, query or fragment")
	}
	host, port, err := net.SplitHostPort(u.Host)
	n, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || host == "" || strings.ContainsAny(host, " \t\r\n") || portErr != nil || n == 0 {
		return nil, errors.New("socks5: invalid proxy host or port")
	}
	user := u.User.Username()
	pass, _ := u.User.Password()
	if len(user) > 255 || len(pass) > 255 || (user == "" && pass != "") {
		return nil, errors.New("socks5: invalid credentials")
	}
	return &Client{endpoint: net.JoinHostPort(host, port), username: user, password: pass, connect: connect, handshake: handshake}, nil
}

func (c *Client) negotiate(conn net.Conn, cmd byte, dst Addr) (Addr, error) {
	method := byte(0)
	if c.username != "" {
		method = 2
	}
	if _, err := conn.Write([]byte{5, 1, method}); err != nil {
		return nil, err
	}
	var reply [3]byte
	if _, err := io.ReadFull(conn, reply[:2]); err != nil {
		return nil, err
	}
	if reply[0] != 5 || reply[1] != method {
		return nil, errors.New("socks5: authentication method rejected")
	}
	if method == 2 {
		if c.password == "" {
			return nil, errors.New("socks5: empty authentication password")
		}
		auth := append([]byte{1, byte(len(c.username))}, c.username...)
		auth = append(auth, byte(len(c.password)))
		auth = append(auth, c.password...)
		if _, err := conn.Write(auth); err != nil {
			return nil, err
		}
		if _, err := io.ReadFull(conn, reply[:2]); err != nil {
			return nil, err
		}
		if reply[0] != 1 || reply[1] != 0 {
			return nil, errors.New("socks5: authentication failed")
		}
	}
	if _, err := conn.Write(append([]byte{5, cmd, 0}, dst...)); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return nil, err
	}
	if reply[0] != 5 || reply[2] != 0 {
		return nil, errors.New("socks5: invalid command response")
	}
	if reply[1] != 0 {
		return nil, fmt.Errorf("socks5: command %d failed (reply %d)", cmd, reply[1])
	}
	return ReadAddr(conn, make([]byte, MaxAddrLen))
}

func (c *Client) command(parent context.Context, cmd byte, dst Addr) (net.Conn, Addr, error) {
	dialer := net.Dialer{Timeout: c.connect}
	conn, err := dialer.DialContext(parent, "tcp", c.endpoint)
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithTimeout(parent, c.handshake)
	defer cancel()
	// Close interrupts blocking reads and writes on cancellation, including a
	// parent with no deadline. Disarm before handing the socket to its owner.
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	deadline, _ := ctx.Deadline()
	err = conn.SetDeadline(deadline)
	var bound Addr
	if err == nil {
		bound, err = c.negotiate(conn, cmd, dst)
	}
	stop()
	if ctx.Err() != nil {
		err = ctx.Err()
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() && !time.Now().Before(deadline) {
		err = context.DeadlineExceeded
	}
	if err == nil {
		err = conn.SetDeadline(time.Time{})
	}
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	return conn, bound, nil
}

func (c *Client) DialTCP(ctx context.Context, _, dst netip.AddrPort) (net.Conn, error) {
	addr := SerializeAddr("", dst.Addr(), dst.Port())
	if !addr.Valid() {
		return nil, errAddress
	}
	conn, _, err := c.command(ctx, CmdConnect, addr)
	return conn, err
}
