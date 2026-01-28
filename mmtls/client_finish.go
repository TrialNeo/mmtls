package mmtls

import (
	"GuMiniChat/utils/GuBuffer"
	"crypto/sha256"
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

	raw := GuBuffer.NewGuPacketFun(func(buf *GuBuffer.GuPacket) {
		data := GuBuffer.NewGuPacketFun(m.clientFinishPayload(cliKey))
		buf.SetUint32(uint32(len(data))).
			SetBytes(data)
	})
	payload := aesGcmEncrypt(m.trafficKey, m.clientSeqLoad(), magicHandshake, raw)
	bin := GuBuffer.NewGuPacketFun(func(buf *GuBuffer.GuPacket) {
		buf.SetUint8(magicHandshake).
			SetUint16(MMTLSVer).
			SetToken(payload)
	})
	m.clientSeqIota()
	// ComputeMasterSecret
	expandedSecret := make([]byte, 32)
	hkdf.Expand(
		sha256.New,
		m.connectKey,
		m.hkdfExpand("expanded secret", m.handshakeHasher)).Read(expandedSecret)
	// AppKey
	appKey, err := m.computeTrafficKey(
		expandedSecret,
		m.hkdfExpand("application data key expansion", m.handshakeHasher))
	if err != nil {
		return nil
	}
	m.appKey = appKey
	// fully complete handshake
	//atomic.StoreInt32(&c.status, 1)
	return bin
}
