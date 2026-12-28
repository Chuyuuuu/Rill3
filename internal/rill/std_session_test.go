package rill

import (
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestStdSessionOwnershipAcrossTransports(t *testing.T) {
	alice, id := testIdentities(t, "shared")
	other, _ := testIdentities(t, "shared")
	peers := NewMultiIdentity(id)
	client := func(name string, key *Identity, psk string) *Client {
		t.Helper()
		if _, err := peers.AddPeer(name, id.LocalPriv, key.LocalPub, psk); err != nil {
			t.Fatal(err)
		}
		cli, err := NewIdentityFromKeys(false, key.LocalPriv, id.LocalPub, psk)
		if err != nil {
			t.Fatal(err)
		}
		return &Client{ctx: t.Context(), Identity: cli}
	}
	bob := client("bob", other, "shared")
	alias := client("alice-2", alice, "another-context")
	owner := &Client{ctx: t.Context(), Identity: alice}

	udp, err := listenUDPPlatform("udp4", "127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	addr := tcp.Addr().String()
	opts := SessionOptions{Lanes: 1, Cover: CoverStdQUIC, QuicCC: "cubic"}
	for _, c := range []*Client{owner, bob, alias} {
		c.Options, c.Server = opts, udp.LocalAddr().String()
	}
	srv := &Server{Identity: id, Peers: peers, Options: opts}
	defer srv.Close()
	go func() { _ = srv.Serve(udp) }()
	go func() { _ = srv.ServeRealityTCP(tcp, "") }()

	a, err := owner.DialRealitySession(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := bob.handshakeStdQUIC(1, 4*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if _, err := bob.makeClientQUICDialer(a)(0, 0, 0, 1); err == nil {
		t.Fatal("QUIC admitted a different registered client")
	}
	lane, err := alias.makeClientQUICDialer(a)(0, 0, 0, 1)
	if err != nil || lane.id != 2 {
		t.Fatalf("same public key should receive the next lane with sequence 1: %v", err)
	}
	if _, err := owner.AttachRealityRail(a, addr); err == nil {
		t.Fatal("TCP reused sequence 1 consumed by QUIC")
	}
	if _, err := owner.AttachRealityRail(b, addr); err == nil {
		t.Fatal("TCP admitted a different registered client")
	}
	if _, err := bob.makeClientQUICDialer(b)(0, 0, 0, 1); err != nil {
		t.Fatalf("rejected TCP join consumed sequence 1 in the second session: %v", err)
	}
	if _, err := owner.AttachRealityRail(a, addr); err != nil {
		t.Fatalf("TCP join with sequence 2: %v", err)
	}
}

func TestStdSessionConcurrentJoin(t *testing.T) {
	cli, id := testIdentities(t, "owner")
	export := func(string, []byte, int) ([]byte, error) { return make([]byte, 32), nil }
	raw, err := buildStdAuthReq(stdAuthMagicQUIC, cli, export, 0, 1, 0, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{Identity: id}
	srv.ensureRuntimeInit()
	defer srv.Close()
	create, err := verifyStdAuthReq(stdAuthMagicQUIC, srv.peerRegistry(), export, raw[:])
	if err != nil {
		t.Fatal(err)
	}
	want := clientPublicKey(id.PeerPub)
	id.PeerPub[0] ^= 1
	sess, _ := srv.admitStdSession(create)
	if sess == nil || sess.owner != want {
		t.Fatal("session did not retain the verified key snapshot")
	}
	req := stdAuthReq{Flags: stdAuthFlagPathJoin, SessionID: sess.sessionID, clientKey: want}
	if got, _ := srv.admitStdSession(req); got != nil {
		t.Fatal("accepted zero join sequence")
	}
	req.JoinSeq = 1
	var accepted atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 16 {
		wg.Go(func() {
			<-start
			if got, _ := srv.admitStdSession(req); got == sess {
				accepted.Add(1)
			}
		})
	}
	close(start)
	wg.Wait()
	if n := accepted.Load(); n != 1 {
		t.Fatalf("concurrent admissions = %d, want 1", n)
	}
	// 停在准入后，不执行挂接或响应。该序号仍不可再用。
	if got, _ := srv.admitStdSession(req); got != nil {
		t.Fatal("admitted sequence was returned before attachment")
	}
}

func TestStdSessionJoinRequiresCurrentLiveSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := &Server{}
		srv.ensureRuntimeInit()
		defer srv.Close()
		key := clientPublicKey{1}
		old := srv.spawnSession(7, nil, key, CoverStdQUIC, 1)
		defer old.Close()
		if other := srv.spawnSession(7, nil, key, CoverStdQUIC, 1); other != nil {
			t.Fatal("duplicate session ID overwrote an existing session")
		}
		req := stdAuthReq{Flags: stdAuthFlagPathJoin, SessionID: 7, JoinSeq: 1, clientKey: key}
		// 模拟查表后实例已被替换，且旧实例的异步清理尚未执行。
		current := NewPlainSession(srv.ctx, true, 7, SessionOptions{})
		current.owner = key
		if prev, _ := srv.sessions.Swap(req.SessionID, current); prev != old {
			t.Fatal("session ID collision changed the registered instance")
		}
		if srv.acceptStdJoin(old, req) || old.joinReplay != (ReplayFilter{}) {
			t.Fatal("stale instance consumed a sequence")
		}
		old.Close()
		synctest.Wait()
		if got, _ := srv.sessions.Load(req.SessionID); got != current {
			t.Fatal("cleanup of stale instance removed its replacement")
		}
		// 不启动清理协程，确定性地覆盖已取消但仍在表中的状态。
		current.Close()
		if got, _ := srv.admitStdSession(req); got != nil || current.joinReplay != (ReplayFilter{}) {
			t.Fatal("closed session consumed a sequence while still registered")
		}
		srv.cancelRuntime()
		if got, _ := srv.admitStdSession(stdAuthReq{clientKey: key}); got != nil {
			t.Fatal("request reopened a cancelled server context")
		}
	})
}
