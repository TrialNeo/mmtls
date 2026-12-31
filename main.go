package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"time"

	"GuMiniChat/mmtls"
)

func main() {
	options := &mmtls.Options{Timeout: 30 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	session, err := mmtls.Dial(ctx, "long.weixin.qq.com", options)
	cancel()
	if err != nil {
		fmt.Println(err)
		return
	}
	defer session.Close()

	short, err := session.ShortSession()
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Printf("MMTLS established: region=%d certVersion=%d ticketLifetime=%d\n",
		session.CertificateRegion(), session.CertificateVersion(), short.Ticket.Lifetime)

	// The session keeps the connection alive and decrypts every long-link
	// frame. No account business envelope is added in this bare protocol demo.
	for {
		packet, err := session.ReadApplication(context.Background())
		if err != nil {
			fmt.Println(err)
			return
		}
		fmt.Printf("command=%d sequence=%d payload=%s\n", packet.Command, packet.Sequence, hex.EncodeToString(packet.Payload))
	}
}
