package mmtls

import (
	"encoding/binary"
	"errors"
)

// ecdheExtensionBuild builds extension 0x10 carrying the two ephemeral P-256
// public points (key ids 5 and 6) and the offered protocol versions.
func (m *MMTLS) ecdheExtensionBuild() ([]byte, error) {
	shares := make([]byte, 0, ecdhKeyCount*(4+2+65))
	for i, key := range m.privateKeys {
		if key == nil {
			return nil, errors.New("mmtls: missing ephemeral ECDH key")
		}
		point, err := sized(key.PublicKey().Bytes())
		if err != nil {
			return nil, err
		}
		share := make([]byte, 0, 4+len(point))
		share = binary.BigEndian.AppendUint32(share, firstECDHKeyID+uint32(i))
		share = append(share, point...)
		shares = append(shares, section(share)...)
	}

	extra := []byte{0, 0, 0, 0, 2}
	extra = binary.BigEndian.AppendUint32(extra, 5)
	extra = binary.BigEndian.AppendUint32(extra, 1000)

	// The caller wraps the extension content once with a u32 length inside the
	// hello's extension list, exactly like the Rust section([1, extension]) layout.
	content := []byte{0x00, 0x10, 0x02}
	content = append(content, shares...)
	content = append(content, extra...)
	return content, nil
}
