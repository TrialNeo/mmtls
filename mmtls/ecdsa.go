package mmtls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"golang.org/x/crypto/hkdf"
	"hash"
	"math/big"
)

var (
	curve = elliptic.P256()

	ServerEcdh = &ecdsa.PublicKey{
		Curve: curve,
		X:     bigintFromHex("1da177b6a5ed34dabb3f2b047697ca8bbeb78c68389ced43317a298d77316d54"),
		Y:     bigintFromHex("4175c032bc573d5ce4b3ac0b7f2b9a8d48ca4b990ce2fa3ce75cc9d12720fa35"),
	}
)

func bigintFromHex(s string) *big.Int {
	b := big.NewInt(0)
	b.SetString(s, 16)
	return b
}

func (m *MMTLS) genKeyPairs() error {
	if m.privateKey == nil {
		public, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			return err
		}
		m.privateKey = public
	}

	if m.verifyEcdh == nil {
		verify, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			return err
		}
		m.verifyEcdh = verify
	}

	return nil
}

func (c *MMTLS) computeEphemeralSecret(x, y, z *big.Int) []byte {
	r, _ := curve.ScalarMult(x, y, z.Bytes())
	s := sha256.Sum256(r.Bytes())
	return s[:]
}

func (c *MMTLS) computeTrafficKey(shareKey, info []byte) (*trafficKeyPair, error) {
	trafficKey := make([]byte, 56)
	if _, err := hkdf.Expand(sha256.New, shareKey, info).Read(trafficKey); err != nil {
		return nil, err
	}
	pair := &trafficKeyPair{}
	pair.clientKey = trafficKey[:16]
	pair.serverKey = trafficKey[16:32]
	pair.clientNonce = trafficKey[32:44]
	pair.serverNonce = trafficKey[44:]
	return pair, nil
}

func (c *MMTLS) verifyEcdsa(data []byte) bool {
	fmt.Println("verifyEcdsa hash", c.handshakeHasher.Sum(nil))
	dataHash := sha256.Sum256(c.handshakeHasher.Sum(nil))
	return ecdsa.VerifyASN1(ServerEcdh, dataHash[:], data)
}

func (c *MMTLS) hkdfExpand(prefix string, hash hash.Hash) []byte {
	info := []byte(prefix)
	if hash != nil {
		info = append(info, hash.Sum(nil)...)
	}
	return info
}

func (c *MMTLS) hmac(k []byte, d []byte) []byte {
	hm := hmac.New(sha256.New, k)
	hm.Write(d)
	return hm.Sum(nil)
}
