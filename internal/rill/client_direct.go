package rill

import (
	"context"
	"time"
)

// Start initializes the Client for programmatic DialStream / OpenUDPFlow usage
// (e.g. Android VpnService TUN netstack) without requiring a local TCP proxy listener.
// It is idempotent and safe to call even if Serve is also started later.
func (c *Client) Start(parent context.Context) error {
	if parent == nil {
		parent = context.Background()
	}
	c.Options.normalize()
	if ifaces := c.effectiveInterfaces(); len(ifaces) == 1 && c.BindSocketFunc == nil {
		if err := bindInterface(&c.dialer, ifaces[0]); err != nil {
			return err
		}
	}
	c.dialer.Timeout = 6 * time.Second

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return errSessionClosed
	}
	if c.ctx == nil {
		c.ctx, c.cancel = context.WithCancel(parent)
	}
	c.mu.Unlock()

	c.udpMu.Lock()
	if c.udpFlows == nil {
		c.udpFlows = make(map[uint32]*clientUDPRelay)
	}
	c.udpMu.Unlock()

	go func() {
		_, _ = c.getSession()
	}()
	return nil
}

// WaitConnected blocks until the initial Rill/4 tunnel session handshake completes
// (or fails), bounded by ctx. Use this after Start() when callers want immediate
// verification of server reachability and mutual authentication.
func (c *Client) WaitConnected(ctx context.Context) error {
	done := make(chan error, 1)
	go func() {
		_, err := c.getSession()
		done <- err
	}()
	if ctx == nil {
		return <-done
	}
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// DialStream opens a multiplexed Rill/4 byte stream to target ("host:port") over
// the persistent multi-lane session, automatically establishing or reconnecting
// the tunnel when needed.
func (c *Client) DialStream(ctx context.Context, target string, initialData []byte) (*Stream, error) {
	sess, err := c.getSession()
	if err != nil {
		return nil, err
	}
	st, err := sess.OpenStream(target, initialData)
	if err != nil {
		return nil, err
	}
	if !c.Options.FastOpen {
		waitCtx := ctx
		if waitCtx == nil {
			var cancel context.CancelFunc
			waitCtx, cancel = context.WithTimeout(c.ctx, 12*time.Second)
			defer cancel()
		}
		if err := st.WaitAccept(waitCtx); err != nil {
			st.Close()
			return nil, err
		}
	}
	return st, nil
}

// OpenUDPFlow registers a direct callback-based UDP datagram flow (zero loopback socket)
// for forwarding TUN UDP packets over Rill/4. The caller must invoke closeFn when done.
func (c *Client) OpenUDPFlow(onReply func(sourceAddr string, payload []byte)) (flowID uint32, send func(target string, payload []byte) error, closeFn func()) {
	flowID = c.nextFlow.Add(1)
	relay := &clientUDPRelay{
		onDatagram: onReply,
	}
	c.udpMu.Lock()
	if c.udpFlows == nil {
		c.udpFlows = make(map[uint32]*clientUDPRelay)
	}
	c.udpFlows[flowID] = relay
	c.udpMu.Unlock()

	send = func(target string, payload []byte) error {
		if len(payload) > maxDatagramPayload {
			return errWire
		}
		sess, err := c.getSession()
		if err != nil {
			return err
		}
		return sess.SendDatagram(flowID, target, payload)
	}
	closeFn = func() {
		c.udpMu.Lock()
		delete(c.udpFlows, flowID)
		c.udpMu.Unlock()
	}
	return flowID, send, closeFn
}

// ResetSession tears down the current underlying tunnel session (e.g. after a mobile
// Wi-Fi <-> 5G network handover) and immediately pre-warms a fresh session.
func (c *Client) ResetSession() {
	c.mu.Lock()
	s := c.session
	c.session = nil
	closed := c.closed || (c.ctx != nil && c.ctx.Err() != nil)
	c.mu.Unlock()
	if s != nil {
		s.Close()
	}
	if !closed {
		go func() {
			_, _ = c.getSession()
		}()
	}
}
