package util

import (
	"math/rand"
	"time"
)

func GenerateRandom(size int) []byte {
	if size == 0 {
		return nil
	}
	r := rand.New(rand.NewSource(time.Now().UnixNano()))
	buf := make([]byte, size)
	r.Read(buf)
	return buf
}
