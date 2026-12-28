package rill

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	maxHTTPHeaderBytes = 16 << 10
	maxHTTPHeaderLines = 128
	httpBadRequestResp = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
	httpBadGatewayResp = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
	httpConnectOKResp  = "HTTP/1.1 200 Connection Established\r\n\r\n"
)

// bufferedConn wraps a net.Conn with a bufio.Reader while preserving TCP CloseWrite.
type bufferedConn struct {
	net.Conn
	br *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.br.Read(p)
}

func (b *bufferedConn) CloseWrite() error {
	if cw, ok := b.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// handleMixed peeks the first byte on a local TCP proxy connection and dispatches
// seamlessly between SOCKS5 (TCP CONNECT + UDP ASSOCIATE) and HTTP/HTTPS proxy.
func (c *Client) handleMixed(app net.Conn) error {
	_ = app.SetDeadline(time.Now().Add(20 * time.Second))
	br := bufio.NewReaderSize(app, 4096)
	first, err := br.Peek(1)
	if err != nil {
		return err
	}
	bc := &bufferedConn{Conn: app, br: br}
	if first[0] == 5 {
		return c.handleSocks(bc)
	}
	if first[0] >= 'A' && first[0] <= 'Z' {
		return c.handleHTTP(bc)
	}
	return errWire
}

// handleHTTP implements zero-dependency HTTP/1.1 CONNECT tunneling and plain HTTP
// forward proxying without pulling in net/http or crypto/tls.
func (c *Client) handleHTTP(app *bufferedConn) error {
	reqLine, err := readHTTPLine(app.br, 4096)
	if err != nil {
		return err
	}
	method, rawTarget, version, ok := parseHTTPRequestLine(reqLine)
	if !ok {
		_, _ = app.Write([]byte(httpBadRequestResp))
		return errWire
	}

	var headers []string
	totalBytes := len(reqLine)
	for {
		line, lerr := readHTTPLine(app.br, 8192)
		if lerr != nil {
			return lerr
		}
		if line == "" {
			break
		}
		totalBytes += len(line)
		if totalBytes > maxHTTPHeaderBytes || len(headers) >= maxHTTPHeaderLines {
			_, _ = app.Write([]byte(httpBadRequestResp))
			return errWire
		}
		headers = append(headers, line)
	}

	if method == "CONNECT" {
		return c.handleHTTPConnect(app, rawTarget)
	}
	return c.handleHTTPForward(app, method, rawTarget, version, headers)
}

func (c *Client) handleHTTPConnect(app *bufferedConn, rawTarget string) error {
	target, err := normalizeHostPort(rawTarget, "443")
	if err != nil {
		_, _ = app.Write([]byte(httpBadRequestResp))
		return err
	}
	sess, err := c.getSession()
	if err != nil {
		_, _ = app.Write([]byte(httpBadGatewayResp))
		return err
	}

	if c.Options.FastOpen {
		if _, err := app.Write([]byte(httpConnectOKResp)); err != nil {
			return err
		}
		var initBuf [900]byte
		n := 0
		if app.br.Buffered() > 0 {
			n, _ = app.Read(initBuf[:])
			_ = app.SetDeadline(time.Time{})
		} else {
			_ = app.SetReadDeadline(time.Now().Add(2 * time.Millisecond))
			var rerr error
			n, rerr = app.Read(initBuf[:])
			_ = app.SetDeadline(time.Time{})
			if rerr != nil {
				var ne net.Error
				if !errors.As(rerr, &ne) || !ne.Timeout() {
					if n == 0 {
						return rerr
					}
				}
			}
		}
		st, err := sess.OpenStream(target, initBuf[:n])
		if err != nil {
			return err
		}
		defer st.Close()
		return st.BridgeConn(app)
	}

	st, err := sess.OpenStream(target, nil)
	if err != nil {
		_, _ = app.Write([]byte(httpBadGatewayResp))
		return err
	}
	defer st.Close()
	waitCtx, cancel := context.WithTimeout(c.ctx, 12*time.Second)
	err = st.WaitAccept(waitCtx)
	cancel()
	if err != nil {
		_, _ = app.Write([]byte(httpBadGatewayResp))
		return err
	}
	if _, err := app.Write([]byte(httpConnectOKResp)); err != nil {
		return err
	}
	_ = app.SetDeadline(time.Time{})
	return st.BridgeConn(app)
}

func (c *Client) handleHTTPForward(app *bufferedConn, method, rawTarget, version string, headers []string) error {
	hostHeader := ""
	for _, h := range headers {
		k, v, ok := strings.Cut(h, ":")
		if ok && strings.EqualFold(strings.TrimSpace(k), "Host") {
			hostHeader = strings.TrimSpace(v)
			break
		}
	}
	target, hostForHeader, originPath, err := parseHTTPForwardTarget(rawTarget, hostHeader)
	if err != nil {
		_, _ = app.Write([]byte(httpBadRequestResp))
		return err
	}

	var reqBuf bytes.Buffer
	reqBuf.Grow(256 + len(headers)*48)
	reqBuf.WriteString(method)
	reqBuf.WriteByte(' ')
	reqBuf.WriteString(originPath)
	reqBuf.WriteByte(' ')
	reqBuf.WriteString(version)
	reqBuf.WriteString("\r\n")

	hasHost := false
	for _, h := range headers {
		k, _, ok := strings.Cut(h, ":")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		if strings.EqualFold(key, "Proxy-Connection") ||
			strings.EqualFold(key, "Proxy-Authorization") ||
			strings.EqualFold(key, "Proxy-Authenticate") ||
			strings.EqualFold(key, "Connection") ||
			strings.EqualFold(key, "Keep-Alive") {
			continue
		}
		if strings.EqualFold(key, "Host") {
			hasHost = true
		}
		reqBuf.WriteString(h)
		reqBuf.WriteString("\r\n")
	}
	if !hasHost {
		reqBuf.WriteString("Host: ")
		reqBuf.WriteString(hostForHeader)
		reqBuf.WriteString("\r\n")
	}
	reqBuf.WriteString("Connection: close\r\n\r\n")

	// Also coalesce any immediately buffered request body bytes for 0-RTT OpenStream.
	if avail := app.br.Buffered(); avail > 0 && reqBuf.Len() < 900 {
		want := min(avail, 900-reqBuf.Len())
		var tmp [900]byte
		n, _ := app.br.Read(tmp[:want])
		if n > 0 {
			reqBuf.Write(tmp[:n])
		}
	}

	sess, err := c.getSession()
	if err != nil {
		_, _ = app.Write([]byte(httpBadGatewayResp))
		return err
	}

	rawReq := reqBuf.Bytes()
	var st *Stream
	var rem []byte
	if c.Options.FastOpen {
		firstLen := min(len(rawReq), 900)
		rem = rawReq[firstLen:]
		st, err = sess.OpenStream(target, rawReq[:firstLen])
		if err != nil {
			_, _ = app.Write([]byte(httpBadGatewayResp))
			return err
		}
	} else {
		rem = rawReq
		st, err = sess.OpenStream(target, nil)
		if err != nil {
			_, _ = app.Write([]byte(httpBadGatewayResp))
			return err
		}
		waitCtx, cancel := context.WithTimeout(c.ctx, 12*time.Second)
		err = st.WaitAccept(waitCtx)
		cancel()
		if err != nil {
			st.Close()
			_, _ = app.Write([]byte(httpBadGatewayResp))
			return err
		}
	}
	defer st.Close()
	_ = app.SetDeadline(time.Time{})

	if len(rem) > 0 {
		if _, err := st.Write(rem); err != nil {
			return err
		}
	}
	return bridgePlainHTTP(st, app)
}

// bridgePlainHTTP bridges a Connection:close HTTP forward proxy stream. Once the
// origin finishes writing the response (EOF), we close app so keep-alive clients
// never stall waiting for half-close cleanup.
func bridgePlainHTTP(st *Stream, app net.Conn) error {
	errCh := make(chan error, 2)
	go func() {
		buf := make([]byte, 32<<10)
		for {
			n, err := app.Read(buf)
			if n > 0 {
				if _, werr := st.Write(buf[:n]); werr != nil {
					_ = app.Close()
					errCh <- werr
					return
				}
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					_ = st.CloseWrite()
					errCh <- nil
					return
				}
				_ = st.CloseWrite()
				errCh <- nil
				return
			}
		}
	}()
	go func() {
		buf := make([]byte, 32<<10)
		for {
			n, err := st.Read(buf)
			if n > 0 {
				if _, werr := app.Write(buf[:n]); werr != nil {
					st.Reset(3)
					_ = app.Close()
					errCh <- werr
					return
				}
			}
			if err != nil {
				_ = app.Close()
				if errors.Is(err, io.EOF) {
					errCh <- nil
					return
				}
				errCh <- err
				return
			}
		}
	}()
	var firstErr error
	for range 2 {
		if err := <-errCh; err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func readHTTPLine(br *bufio.Reader, maxLen int) (string, error) {
	var line []byte
	for {
		frag, isPrefix, err := br.ReadLine()
		if err != nil {
			return "", err
		}
		line = append(line, frag...)
		if len(line) > maxLen {
			return "", errWire
		}
		if !isPrefix {
			return string(line), nil
		}
	}
}

func parseHTTPRequestLine(line string) (method, target, version string, ok bool) {
	sp1 := strings.IndexByte(line, ' ')
	if sp1 <= 0 {
		return "", "", "", false
	}
	rest := line[sp1+1:]
	sp2 := strings.IndexByte(rest, ' ')
	if sp2 <= 0 {
		return "", "", "", false
	}
	method = line[:sp1]
	target = rest[:sp2]
	version = rest[sp2+1:]
	if !strings.HasPrefix(version, "HTTP/1.") || len(version) != 8 {
		return "", "", "", false
	}
	for i := range len(method) {
		ch := method[i]
		if ch < 'A' || ch > 'Z' {
			return "", "", "", false
		}
	}
	return method, target, version, true
}

func normalizeHostPort(raw, defaultPort string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errWire
	}
	if host, port, err := net.SplitHostPort(raw); err == nil {
		if host == "" {
			return "", errWire
		}
		p, perr := strconv.Atoi(port)
		if perr != nil || p < 1 || p > 65535 {
			return "", errWire
		}
		return net.JoinHostPort(host, strconv.Itoa(p)), nil
	}
	if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		host := raw[1 : len(raw)-1]
		if host == "" {
			return "", errWire
		}
		return net.JoinHostPort(host, defaultPort), nil
	}
	if strings.Contains(raw, ":") {
		return "", errWire
	}
	return net.JoinHostPort(raw, defaultPort), nil
}

func parseHTTPForwardTarget(rawTarget, hostHeader string) (dialTarget, hostForHeader, originPath string, err error) {
	if strings.HasPrefix(rawTarget, "http://") || strings.HasPrefix(rawTarget, "HTTP://") {
		rest := rawTarget[7:]
		slash := strings.IndexAny(rest, "/?")
		var authority string
		if slash < 0 {
			authority = rest
			originPath = "/"
		} else {
			authority = rest[:slash]
			originPath = rest[slash:]
			if strings.HasPrefix(originPath, "?") {
				originPath = "/" + originPath
			}
		}
		// Strip optional userinfo@ if present.
		if at := strings.LastIndexByte(authority, '@'); at >= 0 {
			authority = authority[at+1:]
		}
		dialTarget, err = normalizeHostPort(authority, "80")
		if err != nil {
			return "", "", "", err
		}
		return dialTarget, authority, originPath, nil
	}
	if strings.HasPrefix(rawTarget, "/") && hostHeader != "" {
		dialTarget, err = normalizeHostPort(hostHeader, "80")
		if err != nil {
			return "", "", "", err
		}
		return dialTarget, hostHeader, rawTarget, nil
	}
	return "", "", "", errWire
}
