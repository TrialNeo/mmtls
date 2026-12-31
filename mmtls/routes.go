package mmtls

import (
	"errors"
	"strings"
)

// exactShortRoutes are the only routes outside /cgi-bin/micromsg-bin/ that a
// standard short-link request may name. The comparison is exact; query,
// fragment, trailing slash or control bytes are rejected.
var exactShortRoutes = []string{
	"/cgi-bin/mmbiz-bin/wxaattr/wxaattrsync",
	"/cgi-bin/mmbiz-bin/wxaapp/getwxacdndownloadurl",
	"/cgi-bin/mmbiz-bin/bizattr/bizattrsync",
	"/cgi-bin/mmbiz-bin/bizattr/subscribemsg",
	"/cgi-bin/micromsg-bin/mm_ilink_cloud_app_auth",
	"/cgi-bin/mmpay-bin/receivewxhb",
	"/cgi-bin/mmpay-bin/openwxhb",
	"/cgi-bin/mmpay-bin/qrydetailwxhb",
	"/cgi-bin/spr-bin/textlangdetect",
}

const maxRawRPCPathBytes = 256

// ValidateHost accepts only lowercase DNS names under .wechat.com or
// .weixin.qq.com. Ports, IP literals and user information never pass.
func ValidateHost(name string) error {
	if len(name) == 0 || len(name) > 253 || !strings.HasSuffix(name, ".wechat.com") && !strings.HasSuffix(name, ".weixin.qq.com") {
		return errors.New("mmtls: unsupported native server host")
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return errors.New("mmtls: unsupported native server host")
		}
		for i := 0; i < len(label); i++ {
			b := label[i]
			if !(b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '-') {
				return errors.New("mmtls: unsupported native server host")
			}
		}
	}
	return nil
}

// ValidateShortRoute reports whether path is allowed for a standard short-link request.
func ValidateShortRoute(path string) error {
	ordinary := strings.HasPrefix(path, "/cgi-bin/micromsg-bin/")
	if ordinary {
		for i := 0; i < len(path); i++ {
			b := path[i]
			if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '/' || b == '-') {
				ordinary = false
				break
			}
		}
	}
	if ordinary {
		return nil
	}
	for _, route := range exactShortRoutes {
		if path == route {
			return nil
		}
	}
	return errors.New("mmtls: unsupported native short-link route")
}

// validateRawRPCPath allows an opt-in raw RPC path: leading slash, printable
// non-space ASCII without query/fragment/backslash, no .. segment, at most 256 bytes.
func validateRawRPCPath(path string) error {
	if len(path) == 0 || len(path) > maxRawRPCPathBytes || path[0] != '/' {
		return errors.New("mmtls: invalid raw RPC path")
	}
	for i := 0; i < len(path); i++ {
		b := path[i]
		if b < 0x21 || b > 0x7E || b == '?' || b == '#' || b == '\\' {
			return errors.New("mmtls: invalid raw RPC path")
		}
	}
	for _, segment := range strings.Split(path, "/") {
		if segment == ".." {
			return errors.New("mmtls: invalid raw RPC path")
		}
	}
	return nil
}
