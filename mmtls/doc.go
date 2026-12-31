// Package mmtls implements the native MMTLS transport profile used by the
// Linux 4.1.13.26 client.
//
// The low-level MMTLS type exposes the original step-by-step handshake
// (ClientHello, ReadClientHello, ClientFinish, ClientNoop). A complete
// long-link session is obtained with Dial; Session sends and receives
// encrypted long-link frames and carries the resumption material returned by
// ShortSession.
//
// Short-link requests use the access PSK and ticket from that handshake:
// ShortExchange performs one early-data request over HTTP and returns the
// decrypted reply plaintext. ShortLinkCache keeps one host's resumption
// material in memory and enforces its lifetime and freshness bounds.
//
// MMTLS protects the transport. Authentication and encryption inside the
// business envelope (account cookies, session keys, CGI payloads) belongs to
// the embedding application.
package mmtls
