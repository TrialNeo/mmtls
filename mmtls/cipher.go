package mmtls

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"fmt"
)

func aesGcmDecrypt(recordType uint8, keys *trafficKeyPair, serverSeqNum uint32, data []byte, length uint16) []byte {
	c, err := aes.NewCipher(keys.serverKey)
	if err != nil {
		return nil
	}
	aead, err := cipher.NewGCM(c)
	if err != nil {
		return nil
	}
	nonce := make([]byte, 12)
	copy(nonce, keys.serverNonce)
	xorNonce(nonce, serverSeqNum)
	aad := make([]byte, 13)
	binary.BigEndian.PutUint64(aad, uint64(serverSeqNum))
	aad[8] = recordType
	binary.BigEndian.PutUint16(aad[9:], MMTLSVer)
	binary.BigEndian.PutUint16(aad[11:], length)
	dst, err := aead.Open(nil, nonce, data, aad)
	if err != nil {
		fmt.Printf("AESGCM解密失败: %v, AAD: %X, Nonce: %X\n", err, aad, nonce)
		return nil
	}
	return dst
}

func aesGcmEncrypt(keys *trafficKeyPair, clientSeqNum uint32, recordType uint8, data []byte) []byte {
	c, err := aes.NewCipher(keys.clientKey)
	if err != nil {
		return nil
	}
	aead, err := cipher.NewGCM(c)
	if err != nil {
		return nil
	}

	nonce := make([]byte, 12)
	copy(nonce, keys.clientNonce)
	xorNonce(nonce, clientSeqNum)

	aad := make([]byte, 13)
	binary.BigEndian.PutUint64(aad, uint64(clientSeqNum))
	aad[8] = recordType
	binary.BigEndian.PutUint16(aad[9:], MMTLSVer)
	binary.BigEndian.PutUint16(aad[11:], uint16(len(data)+16))
	dst := aead.Seal(nil, nonce, data, aad)
	//fmt.Printf("Encrypt(len:%d/%d seq:%d):\nnonce\n%saad\n%s\n%s\n%s\n", len(data), len(aad), clientSeqNum, hex.Dump(nonce), hex.Dump(aad), hex.Dump(data), hex.Dump(dst))
	return dst
}
