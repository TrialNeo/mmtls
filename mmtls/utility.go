package mmtls

import (
	"encoding/binary"
)

func xorNonce(nonce []byte, seq uint32) {
	seqBytes := make([]byte, 4)
	binary.LittleEndian.PutUint32(seqBytes, seq)
	for i := 0; i < 4; i++ {
		pos := len(nonce) - i - 1
		nonce[pos] = nonce[pos] ^ seqBytes[i]
	}
}
