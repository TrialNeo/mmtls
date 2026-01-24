package main

import (
	"GuMiniChat/mmtls"
	util "GuMiniChat/utils"
	"fmt"
	"io"
	"net"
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
	mc.ReadClientHello(buf[:n])
	clientFinish := mc.ClientFinish()
	fmt.Println("ClientFinish", util.BinToHex(clientFinish))
	n, err = conn.Write(clientFinish)

	//buf = make([]byte, 2048)
	//n, err = conn.Read(buf)
	//if err == io.EOF {
	//	return
	//}
	//fmt.Println(util.BinToHex(buf[:n]))

	noop := mc.ClientNoop()
	n, err = conn.Write(noop)
	fmt.Println("noop", util.BinToHex(noop))
	n, err = conn.Write(clientFinish)
	for {
		buf = make([]byte, 2048)
		n, err = conn.Read(buf)
		if err != io.EOF {
			continue
		}
		fmt.Printf(util.BinToHex(buf[:n]))
	}

}
