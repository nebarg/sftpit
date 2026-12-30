package sftpproxy_test

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
	"testing/synctest"

	"github.com/nebarg/sftpit/internal/sftpproxy"
	"github.com/nebarg/sftpit/internal/sftpwire"
)

func TestCorruptUploadStoresOneFileHoweverItIsWritten(t *testing.T) {
	file := make([]byte, 200_000)
	rand.NewChaCha8([32]byte{}).Read(file)
	flipped := slices.Clone(file)
	for i := range 30 {
		flipped[99_990+i] ^= 1
	}
	tests := []struct {
		name       string
		corruption sftpproxy.CorruptUpload
		// stored is the file the backend must end up with.
		stored []byte
	}{
		{
			name:       "truncate",
			corruption: sftpproxy.CorruptUpload{Corruption: sftpproxy.Truncate, Offset: 100_000},
			stored:     file[:100_000],
		},
		{
			name:       "truncate to nothing",
			corruption: sftpproxy.CorruptUpload{Corruption: sftpproxy.Truncate},
		},
		{
			name:       "truncate beyond the end",
			corruption: sftpproxy.CorruptUpload{Corruption: sftpproxy.Truncate, Offset: 210_000},
			stored:     file,
		},
		{
			name:       "flip bytes",
			corruption: sftpproxy.CorruptUpload{Corruption: sftpproxy.FlipBytes, Offset: 99_990, Length: 30},
			stored:     flipped,
		},
	}

	for _, order := range replyOrders {
		for _, tt := range tests {
			for _, size := range []int{readSize, 1000, 7777} {
				for _, shuffled := range []bool{false, true} {
					name := fmt.Sprintf("%v/%s/writes of %d", order, tt.name, size)
					if shuffled {
						name += " shuffled"
					}
					t.Run(name, func(t *testing.T) {
						synctest.Test(t, func(t *testing.T) {
							p := startProxy(t, inMemoryBackend(t), sftpproxy.Options{
								Faults: faultsOf(func(r sftpproxy.Request) sftpproxy.Action {
									if open, ok := r.Packet.(*sftpwire.Open); ok && open.Flags&sftpwire.OpenWrite != 0 {
										return tt.corruption
									}
									return nil
								}),
								ReplyOrder: order,
							})
							p.client.init(t, 3)
							h := openFile(t, p.client, "/f", sftpwire.OpenWrite|sftpwire.OpenCreate|sftpwire.OpenTruncate)

							var writes []sftpwire.Packet
							for offset := 0; offset < len(file); offset += size {
								writes = append(writes, &sftpwire.Write{Handle: h, Offset: uint64(offset), Data: file[offset:min(offset+size, len(file))]})
							}
							if shuffled {
								rand.New(rand.NewChaCha8([32]byte{2})).Shuffle(len(writes), func(i, j int) { writes[i], writes[j] = writes[j], writes[i] })
							}
							// Every write is answered with success, in
							// pipelined batches.
							for batch := range slices.Chunk(writes, 32) {
								p.client.sendTogether(t, batch...)
								for range batch {
									if id, reply := p.client.receiveReply(t); !isOK(reply) {
										t.Fatalf("write %d = %s, want success", id, describe(reply))
									}
								}
							}
							p.client.send(t, 1, &sftpwire.Close{Handle: h})
							assertOK(t, p.client, 1)

							if got := readFile(t, p.client, "/f"); !bytes.Equal(got, tt.stored) {
								t.Errorf("stored %d bytes, want %d of the corrupted file", len(got), len(tt.stored))
							}
						})
					})
				}
			}
		}
	}
}

func isOK(p sftpwire.Packet) bool {
	st, ok := p.(*sftpwire.StatusReply)
	return ok && st.Code == sftpwire.StatusOK
}

// readFile returns what reading name through to EOF returns.
func readFile(t *testing.T, c *rawClient, name string) []byte {
	t.Helper()
	h := openFile(t, c, name, sftpwire.OpenRead)
	var data []byte
	for {
		c.send(t, 2, &sftpwire.Read{Handle: h, Offset: uint64(len(data)), Length: readSize})
		_, reply := c.receiveReply(t)
		d, ok := reply.(*sftpwire.DataReply)
		if !ok {
			break
		}
		data = append(data, d.Data...)
	}
	c.send(t, 3, &sftpwire.Close{Handle: h})
	assertOK(t, c, 3)
	return data
}

func TestCorruptUploadForwardsOnlyWhatItStores(t *testing.T) {
	truncate := sftpproxy.CorruptUpload{Corruption: sftpproxy.Truncate, Offset: 100}
	tests := []struct {
		name       string
		corruption sftpproxy.CorruptUpload
		// write is the offset and length of the client's write.
		write read
		// keep is how many of the write's bytes, from its first, reach the
		// backend; 0 means the write never does.
		keep int
	}{
		{"truncate below", truncate, read{0, 100}, 100},
		{"truncate across", truncate, read{90, 20}, 10},
		{"truncate beyond", truncate, read{100, 20}, 0},
		{"flip outside", sftpproxy.CorruptUpload{Corruption: sftpproxy.FlipBytes, Offset: 100, Length: 5}, read{105, 20}, 20},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p, fb := startProxyOnFake(t, sftpproxy.Options{Faults: inSequence(tt.corruption)})
				openForUpload(t, p, fb, "h")

				w := write("h", tt.write.offset, int(tt.write.length))
				p.client.send(t, 2, w)
				if tt.keep == 0 {
					fb.assertNoRequest(t)
				} else {
					req := fb.next(t)
					if got, ok := req.packet.(*sftpwire.Write); !ok || got.Offset != tt.write.offset || !bytes.Equal(got.Data, w.Data[:tt.keep]) {
						t.Fatalf("backend received %#v, want a write of %v at %d", req.packet, w.Data[:tt.keep], tt.write.offset)
					}
					fb.reply(t, req.id, status(sftpwire.StatusOK))
				}
				p.client.assertStatus(t, 2, sftpwire.StatusOK, "Success")
			})
		})
	}
}

func TestCorruptUploadIsReservedBeforeItsFirstChange(t *testing.T) {
	const at, length = 100, 50
	for _, corruption := range []sftpproxy.Corruption{sftpproxy.Truncate, sftpproxy.FlipBytes} {
		for _, reserved := range []bool{true, false} {
			t.Run(fmt.Sprintf("%v/reserved %v", corruption, reserved), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					var calls int
					p, fb := startProxyOnFake(t, sftpproxy.Options{Faults: inSequence(sftpproxy.CorruptUpload{
						Corruption: corruption,
						Offset:     at,
						Length:     length,
						Reserve:    func() bool { calls++; return reserved },
					})})
					openForUpload(t, p, fb, "h")

					for i, r := range []read{{0, 50}, {90, 20}, {110, 20}} {
						id := uint32(i + 2)
						p.client.send(t, id, write("h", r.offset, int(r.length)))
						synctest.Wait()
						if want := min(i, 1); calls != want {
							t.Fatalf("Reserve called %d times after %d writes, want %d", calls, i+1, want)
						}
						if reserved {
							// Other tests check what the corruption stores.
							continue
						}
						req := fb.next(t)
						if got, ok := req.packet.(*sftpwire.Write); !ok || got.Offset != r.offset || len(got.Data) != int(r.length) {
							t.Fatalf("backend received %#v, want the write the declined corruption leaves alone", req.packet)
						}
						fb.reply(t, req.id, status(sftpwire.StatusOK))
						p.client.assertStatus(t, id, sftpwire.StatusOK, "Success")
					}
					if calls != 1 {
						t.Errorf("Reserve called %d times, want once, at the first write the corruption changes", calls)
					}
				})
			})
		}
	}
}
