package mmtls

import (
	"GuMiniChat/utils/GuBuffer"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"golang.org/x/crypto/hkdf"
)

/*
ClientFinish 完成ClientHello之后根据返回内容进行完成请求
*/
func (m *MMTLS) ClientFinish() []byte {
	cliKey := make([]byte, 32)
	_, _ = hkdf.Expand(
		sha256.New,
		m.connectKey,
		m.hkdfExpand("client finished", nil),
	).Read(cliKey)

	cliKey = m.hmac(cliKey, m.handshakeHasher.Sum(nil))
	fmt.Println("hash gen clikey", m.handshakeHasher.Sum(nil))

	raw := GuBuffer.NewGuPacketFun(func(buf *GuBuffer.GuPacket) {
		data := GuBuffer.NewGuPacketFun(m.clientFinishPayload(cliKey))
		buf.SetUint32(uint32(len(data))).
			SetBytes(data)
	})
	fmt.Println(hex.Dump(raw), m.clientSeqLoad(), MMTLSVer, magicHandshake, len(raw))
	payload := aesGcmEncrypt(m.trafficKey, m.clientSeqLoad(), magicHandshake, raw)
	bin := GuBuffer.NewGuPacketFun(func(buf *GuBuffer.GuPacket) {
		buf.SetUint8(magicHandshake).
			SetUint16(MMTLSVer).
			SetToken(payload)
	})
	fmt.Printf("Send ClientFinish packet(%d):\n%s", len(bin), hex.Dump(bin))

	m.clientSeqIota()
	// ComputeMasterSecret
	expandedSecret := make([]byte, 32)
	hkdf.Expand(
		sha256.New,
		m.connectKey,
		m.hkdfExpand("expanded secret", m.handshakeHasher)).Read(expandedSecret)
	fmt.Println("hash12", m.handshakeHasher.Sum(nil))

	// AppKey
	appKey, err := m.computeTrafficKey(
		expandedSecret,
		m.hkdfExpand("application data key expansion", m.handshakeHasher))
	fmt.Println("hash13", m.handshakeHasher.Sum(nil))
	if err != nil {
		return nil
	}
	m.appKey = appKey
	fmt.Println("appKey1", m.appKey)
	// fully complete handshake
	//atomic.StoreInt32(&c.status, 1)
	return bin
}
