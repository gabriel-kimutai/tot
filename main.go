package main

import (
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"strings"
	"time"
)

const (
	IPAD = 0x36
	OPAD = 0x5C
)

func hmacSHA256(key, text []byte) []byte {
	k := key

	// if key is longer than block size hash it first
	if len(k) > sha256.BlockSize {
		h := sha256.Sum256(k)
		k = h[:]
	}

	// pad key with `0x00` if shorter than block size
	paddedKey := make([]byte, sha256.BlockSize)
	copy(paddedKey, k)

	op := make([]byte, sha256.BlockSize)
	ip := make([]byte, sha256.BlockSize)

	for i := range sha256.BlockSize {
		ip[i] = paddedKey[i] ^ IPAD
		op[i] = paddedKey[i] ^ OPAD
	}

	// write inner hash
	hi := sha256.New()
	hi.Write(ip)
	hi.Write([]byte(text))
	innerSum := hi.Sum(nil)

	// outter sum
	ho := sha256.New()
	ho.Write(op)
	ho.Write(innerSum)

	return ho.Sum(nil)

}

func truncateHMACSHA256(hmac []byte) int {
	offset := hmac[len(hmac)-1] & 0xf
	binCode := int32(hmac[offset]&0x7f)<<24 |
		int32(hmac[offset+1]&0xff)<<16 |
		int32(hmac[offset+2]&0xff)<<8 |
		int32(hmac[offset+3]&0xff)
	return int(binCode % 1000000)
}

func main() {
	secretStr := "3ZCGF3Q7XQW6W55DA7ZDV6GCRDR2IUGEV5TBFW3E324QU66M"
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(secretStr))
	if err != nil {
		panic(err)
	}
	T := (time.Now().Unix()) / 30
	timeBytes := make([]byte, 8)
	binary.BigEndian.PutUint64(timeBytes, uint64(T))

	out := hmacSHA256(key, timeBytes)

	binCode := truncateHMACSHA256(out)
	fmt.Println(binCode)
}
