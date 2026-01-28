package main

import (
	"GuMiniChat/mmtls"
	util "GuMiniChat/utils"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strings"
)

func main() {
	mc := mmtls.NewMMTLS()
	conn, err := net.Dial("tcp", "long.weixin.qq.com:80")
	if err != nil {
		fmt.Println(err.Error())
		return
	}
	defer conn.Close()
	clientHello := mc.ClientHello()
	n, err := conn.Write(clientHello)
	buf := make([]byte, 2048)
	n, err = conn.Read(buf)
	if err == io.EOF {
		return
	}
	fmt.Println(strings.ToUpper(hex.EncodeToString(buf[:n])))
	mc.ReadClientHello(buf[:n])
	clientFinish := mc.ClientFinish()
	n, err = conn.Write(clientFinish)

	fmt.Println(err)

	noop := mc.ClientNoop()
	n, err = conn.Write(noop)
	buf = make([]byte, 2048)
	for {
		n, err = conn.Read(buf)
		if err == io.EOF {
			return
		}
		fmt.Println(util.BinToHex(buf[:n]))
	}

}
