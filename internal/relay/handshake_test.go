package relay

import (
	"bytes"
	"io"
	"net"
	"testing"
	"testing/iotest"
	"time"

	"github.com/go-gost/relay"
)

type fragmentedConn struct {
	net.Conn
	reader io.Reader
}

func (c fragmentedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

func TestFragmentedRelayHandshake(t *testing.T) {
	const payload = "first payload"
	stream := func(frame []byte) net.Conn {
		return fragmentedConn{reader: iotest.OneByteReader(io.MultiReader(bytes.NewReader(frame), bytes.NewBufferString(payload)))}
	}
	check := func(r io.Reader, frame []byte) {
		t.Helper()
		got := make([]byte, len(frame)+len(payload))
		for i := range got {
			if _, err := io.ReadFull(r, got[i:i+1]); err != nil {
				t.Fatal(err)
			}
		}
		if !bytes.Equal(got[:len(frame)], frame) || string(got[len(frame):]) != payload {
			t.Fatal("relay frame or pipelined payload changed")
		}
	}
	var request bytes.Buffer
	req := relay.Request{Version: relay.Version1, Cmd: relay.CmdConnect, Features: []relay.Feature{
		&relay.NetworkFeature{Network: relay.NetworkUDP},
		&relay.MetadataFeature{KVs: map[string]string{meterFeature: "ticket", lineProbeFeature: plainLineProbe}},
	}}
	if _, err := req.WriteTo(&request); err != nil {
		t.Fatal(err)
	}
	g := &guard{Conn: stream(request.Bytes())}
	check(g, request.Bytes())
	if g.first != nil || g.ticket != "ticket" || g.lineProbe != plainLineProbe {
		t.Fatal("request retention or missing metadata")
	}
	var responses bytes.Buffer
	for _, value := range []string{"ready", "ok:3"} {
		resp := relay.Response{Version: relay.Version1, Status: relay.StatusOK, Features: []relay.Feature{&relay.MetadataFeature{KVs: map[string]string{lineProbeFeature: value, meterFeature: "1"}}}}
		if _, err := resp.WriteTo(&responses); err != nil {
			t.Fatal(err)
		}
	}
	var ready relay.Response
	frames := responses.Bytes()
	n, err := ready.ReadFrom(bytes.NewReader(frames))
	if err != nil {
		t.Fatal(err)
	}
	c := &meterNegotiation{Conn: stream(frames), timing: &lineTiming{sent: time.Now()}}
	check(c, frames[n:])
	if c.reply != nil || !c.metered || c.timing.line == nil || c.timing.exit == nil || c.timing.exit.LatencyMS != 3 {
		t.Fatal("probe timing, metering or frame release failed")
	}
}
