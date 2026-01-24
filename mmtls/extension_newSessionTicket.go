package mmtls

import (
	"GuMiniChat/utils/GuBuffer"
	"crypto/sha256"
	"fmt"
	"golang.org/x/crypto/hkdf"
)

type sessionTicket struct {
	ticketType     byte // reversed unknown
	ticketLifeTime uint32
	ticketAgeAdd   []byte
	reversed       uint32 // always 0x48
	nonce          []byte // 12 bytes nonce
	ticket         []byte
}

/*
extNewSessionTicketHandler serverSeq = 2的时候的包
*/
func (m *MMTLS) extNewSessionTicketHandler(pack *GuBuffer.GuUnPacket) {
	count := pack.GetUint8()
	m.SessionTickets = make([]sessionTicket, count)
	for i := 0; i < int(count); i++ {
		ticket := readSessionTicket(pack.GetBin(int(pack.GetUint32())))
		m.SessionTickets = append(m.SessionTickets, *ticket)
	}
	pskAccess := make([]byte, 32)
	hkdf.Expand(
		sha256.New,
		m.connectKey,
		m.hkdfExpand("PSK_ACCESS", m.handshakeHasher)).Read(pskAccess)

	pskRefresh := make([]byte, 32)
	hkdf.Expand(
		sha256.New,
		m.connectKey,
		m.hkdfExpand("PSK_REFRESH", m.handshakeHasher)).Read(pskRefresh)
	fmt.Println("hash extNewSessionTicketHandler", m.handshakeHasher.Sum(nil))

}

func readSessionTicket(buf []byte) *sessionTicket {
	t := new(sessionTicket)
	GuBuffer.NewGuUnPacketFun(buf, func(buf *GuBuffer.GuUnPacket) {
		t.ticketType = buf.GetUint8()
		t.ticketLifeTime = buf.GetUint32()
		t.ticketAgeAdd = buf.GetToken()
		t.reversed = buf.GetUint32()
		t.nonce = buf.GetToken()
		t.ticket = buf.GetToken()
	})

	return t
}
