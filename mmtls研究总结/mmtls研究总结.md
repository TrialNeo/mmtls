# MMTLS 协议研究总结

## 1 背景前提

最开始就是想看看别人是怎么做的，让自己在实际开发中也有好的方案可以参考。

> **声明：本文档仅为个人技术学习与研究目的而撰写，不涉及任何微信业务层用户数据。所有分析均在合法授权的个人测试环境中进行，严禁用于任何非法用途。**

本文以 x64dbg、IDA 的逆向结果为主，结合 Golang 代码对照整理；文中的“新版 Go 实现”指本仓库这次补全后的代码。

## 2 研究思路

### 2.1 基本架构和 TLS“外壳”

<p align="center">
  <img src="mmtls_fig1.png" alt="总体架构" width="720" style="max-width:100%; height:auto;" />
</p>
<p align="center"><sub>Fig.1 总体架构</sub></p>

从总体架构可以看出，MMTLS 处在业务层和网络连接层之间，充当**“中间层”**，为业务层提供安全保障。

<p align="center">
  <img src="mmtls_fig2.webp" alt="MMTLS 协议内部" width="640" style="max-width:100%; height:auto;" />
</p>
<p align="center"><sub>Fig.2 mmtls 协议内部</sub></p>

抓包看到主要有这四种通讯类型，每一种在代码里都有对应处理。

**为了方便观察，这里 hook 了 ws2_32.dll 的 send 和 recv。**

<p align="center">
  <img src="file-20260129232804265.png" alt="hook send 抓包" width="780" style="max-width:100%; height:auto;" />
</p>
<p align="center">
  <img src="file-20260129232844036.png" alt="hook recv 抓包" width="780" style="max-width:100%; height:auto;" />
</p>

这里用 Golang 列出大致的常量（命名不一定准哈）：

```go
const (
	magicAlert     = uint8(0x15) // Alert / 关闭
	magicHandshake = uint8(0x16) // 握手
	magicRecord    = uint8(0x17) // 应用数据
	magicSystem    = uint8(0x19) // early data / 系统记录
)
```

MMTLS 在设计上借鉴了 TLS 1.3，可以拿 Wireshark 里的 TLS 记录对照着看：

<p align="center">
  <img src="file-20260129233334177.png" alt="Wireshark TLS 记录对照" width="780" style="max-width:100%; height:auto;" />
</p>

记录头都是 `Opaque Type(1 byte) + Version(2 bytes) + Length(2 bytes) + Encrypted Data(Length bytes)`，MMTLS 也一样。回头看前面那两张抓包图：

<p align="center">
  <img src="file-20260129232804265.png" alt="hook send 抓包" width="780" style="max-width:100%; height:auto;" />
</p>
<p align="center">
  <img src="file-20260129232844036.png" alt="hook recv 抓包" width="780" style="max-width:100%; height:auto;" />
</p>


| Opaque Type | Version | Length | Encrypted Data |
| ----------- | ------- | ------ | -------------- |
| 16          | F1 04   | 01 6E  | ..........     |
| 17          | F1 04   | 00 20  | ..........     |

表格是十六进制。记录头里的版本是大端，所以看到的是 `F1 04`；hello 里面的版本字段是小端，字节序是 `04 F1`，这两个很容易看反。

> [!quote] 基于TLS1.3的微信安全通信协议mmtls介绍
>
> Alert协议用于通知对端发生错误，希望对端关闭连接，目前mmtls为了避免server存在过多TCP Time-Wait状态，Alert消息只会server发送给client，由client主动关闭连接。

这就是 `Opaque Type = 0x15` 的情况：服务端发 Alert，客户端收到后主动关闭连接。

## 3 握手流程

因为之前不了解椭圆曲线，去 Bilibili 补了一下[公钥加密技术 ECC 椭圆曲线加密算法原理](https://www.bilibili.com/video/BV1BY411M74G/?spm_id_from=333.1391.0.0)。

<p align="center">
  <img src="file-20260129235139420.png" alt="椭圆曲线示意" width="560" style="max-width:100%; height:auto;" />
</p>

根据官方开源的 [Tencent/mars](https://github.com/Tencent/mars)，顺着 longlink 一路跟到 `req2buf`，发现很多核心算法里都有 `mmcrypto` 这个字符串 hh。

<p align="center">
  <img src="file-20260218112332331.png" alt="longlink req2buf 与 mmcrypto" width="760" style="max-width:100%; height:auto;" />
</p>

先把一次完整的长连接握手顺序记在这里（新版 Go 代码就是按这个顺序走的）：

1. **ClientHello**：客户端带上两把临时 P-256 公钥（key id 5 和 6）、随机数和时间戳。
2. **ServerHello**：服务端选客户端的一把公钥，返回自己的临时公钥，同时告诉客户端用哪个证书区域和版本。
3. **Signature**：服务端用证书私钥对当前握手记录签名，客户端用内置的 pin 公钥验签，确认对面确实是服务端。
4. **NewSessionTicket**：服务端下发 ticket，并由此派生短连接要用的 `PSK_ACCESS`。
5. **Finished**：服务端发来 HMAC 校验值，客户端核对无误后再回自己的 Finished。
6. **NOOP**：客户端立刻发一个空 NOOP，服务端回 NOOP Reply，握手完成。

## 4 密码学

### 4.1 ECDHE

#### 4.1.1 原理

[公钥加密技术ECC椭圆曲线加密算法原理_哔哩哔哩_bilibili](https://www.bilibili.com/video/BV1BY411M74G/?spm_id_from=333.1391.0.0)，这里讲得很好，就是那个乘法分配律好家伙。

#### 4.1.2 流程

客户端在每次握手时会生成两把临时 P-256 密钥对（key id 分别是 5、6），ClientHello 里把两个公钥都带上；服务端在 ServerHello 里选其中一把，并返回它自己的临时公钥。
这里Go代码参考[anonymous5l/mmtls: wechat mmtls protocol handshake implement](https://github.com/anonymous5l/mmtls)
拿到对方公钥后，用自己的私钥和服务端公钥计算出共享密钥。

```go
m.connectKey = m.computeEphemeralSecret(  
    m.serverPublicKey.X,  
    m.serverPublicKey.Y,  
    m.privateKey.D,  
)
```

> 旧版 Go 代码虽然把两个临时公钥都发出去了，但计算共享密钥时只用了 `m.privateKey`，没有按服务端选中的 key id 取对应私钥。新版改成按 id 选私钥，再用 `crypto/ecdh` 的 `ECDH` 得到固定 32 字节的共享 X 坐标（前导 0 不能丢），最后做一次 SHA-256。

### 4.2 HKDF 密钥扩展

同一份共享密钥不能直接拿来做所有事，MMTLS 用 HKDF-Expand，换不同的 label 就能派生不同用途的密钥。新版 Go 和 Rust 实现对下来大概用到这些：

- `handshake key expansion`：握手阶段加解密用的 key / IV
- `PSK_ACCESS`：长连接握手完成后派生，给短连接用
- `server finished` / `client finished`：校验双方 Finished 的 HMAC key
- `expanded secret` → `application data key expansion`：正式应用数据的 key / IV
- `early data key expansion`：短连接请求里加密 route 的 key / IV

> 旧版代码里还算过一个 `PSK_REFRESH`，目前抓到的长连接流程里没有用到它，先记一笔。整体看就是同一套 HKDF，只是 label 不同。

### 4.3 AES-GCM 加密

#### 4.3.1 mmcrypto == OpenSslCryptoUtil == AesGcmEncrypt

<p align="center">
  <img src="file-20260218112332327.png" alt="AesGcmEncrypt" width="780" style="max-width:100%; height:auto;" />
</p>

这个算法肯定是借来用的，我们翻一下看看大概是怎么个流程，参考这篇文章：[对称加密算法AES之GCM模式简介及在OpenSSL中使用举例-CSDN博客](https://blog.csdn.net/fengbingchun/article/details/106113185)。

> 下面贴的是网上 OpenSSL **AES-256-GCM** 的通用示例，只是用来对照流程。MMTLS 实际用的是 **AES-128-GCM**（key 16 字节、nonce 12 字节、tag 16 字节），别被示例里的 `aes_256` 带偏了。

```cpp
namespace {
 
static const unsigned char gcm_key[] = { // 32 bytes, Key
	0xee, 0xbc, 0x1f, 0x57, 0x48, 0x7f, 0x51, 0x92, 0x1c, 0x04, 0x65, 0x66,
	0x5f, 0x8a, 0xe6, 0xd1, 0x65, 0x8b, 0xb2, 0x6d, 0xe6, 0xf8, 0xa0, 0x69,
	0xa3, 0x52, 0x02, 0x93, 0xa5, 0x72, 0x07, 0x8f
};
 
static const unsigned char gcm_iv[] = { // 12 bytes, IV(Initialisation Vector)
	0x99, 0xaa, 0x3e, 0x68, 0xed, 0x81, 0x73, 0xa0, 0xee, 0xd0, 0x66, 0x84
};
 
// Additional Authenticated Data(AAD): it is not encrypted, and is typically passed to the recipient in plaintext along with the ciphertext
static const unsigned char gcm_aad[] = { // 16 bytes
	0x4d, 0x23, 0xc3, 0xce, 0xc3, 0x34, 0xb4, 0x9b, 0xdb, 0x37, 0x0c, 0x43,
	0x7f, 0xec, 0x78, 0xde
};
 
std::unique_ptr<unsigned char[]> aes_gcm_encrypt(const char* plaintext, int& length, unsigned char* tag)
{
	EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
	// Set cipher type and mode
	EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr);
	// Set IV length if default 96 bits is not appropriate
		EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, sizeof(gcm_iv), nullptr);
	// Initialise key and IV
	EVP_EncryptInit_ex(ctx, nullptr, nullptr, gcm_key, gcm_iv);
	// Zero or more calls to specify any AAD
	int outlen;
	EVP_EncryptUpdate(ctx, nullptr, &outlen, gcm_aad, sizeof(gcm_aad));
	unsigned char outbuf[1024];
	// Encrypt plaintext
	EVP_EncryptUpdate(ctx, outbuf, &outlen, (const unsigned char*)plaintext, strlen(plaintext));
	length = outlen;
	std::unique_ptr<unsigned char[]> ciphertext(new unsigned char[length]);
	memcpy(ciphertext.get(), outbuf, length);
	// Finalise: note get no output for GCM
	EVP_EncryptFinal_ex(ctx, outbuf, &outlen);
	// Get tag
	EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, outbuf);
	memcpy(tag, outbuf, 16);
	// Clean up
	EVP_CIPHER_CTX_free(ctx);
	return ciphertext;
}
 
std::unique_ptr<unsigned char[]> aes_gcm_decrypt(
const unsigned char* ciphertext, 
int& length, 
const unsigned char* tag)
{
	EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
	// Select cipher
	EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr);
	// Set IV length, omit for 96 bits
	EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, sizeof(gcm_iv), nullptr);
	// Specify key and IV
	EVP_DecryptInit_ex(ctx, nullptr, nullptr, gcm_key, gcm_iv);
	int outlen;
	// Zero or more calls to specify any AAD
	EVP_DecryptUpdate(ctx, nullptr, &outlen, gcm_aad, sizeof(gcm_aad));
	unsigned char outbuf[1024];
	// Decrypt plaintext
	EVP_DecryptUpdate(ctx, outbuf, &outlen, ciphertext, length);
	// Output decrypted block
	length = outlen;
	std::unique_ptr<unsigned char[]> plaintext(new unsigned char[length]);
	memcpy(plaintext.get(), outbuf, length);
	// Set expected tag value
	EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, (void*)tag);
	// Finalise: note get no output for GCM
	int rv = EVP_DecryptFinal_ex(ctx, outbuf, &outlen);
	// Print out return value. If this is not successful authentication failed and plaintext is not trustworthy.
	fprintf(stdout, "Tag Verify %s\n", rv > 0 ? "Successful!" : "Failed!");
	EVP_CIPHER_CTX_free(ctx);
	return plaintext;
}

```

#### EVP_EncryptInit_ex

这个跑x64可以知道是24

<p align="center">
  <img src="file-20260218112332293.png" alt="EVP_EncryptInit_ex 调试" width="780" style="max-width:100%; height:auto;" />
</p>

翻一下正版openssl看看是怎么个情况

1. [21.5 对称加解密函数_OpenSSL 中文手册](https://www.openssl.net.cn/docs/136.html)
2. [Openssl 对称加解密函数 - EVP_Cipher、EVP_Encrypt、EVP_Decryp 系列-CSDN博客](https://blog.csdn.net/QCZL_CC/article/details/120010268)

```cpp
/**
加密inl缓冲区中的inl字节in并将加密版本写入out。可以多次调用此函数来加密连续的数据块。
写入的数据量取决于加密数据的块对齐。对于大多数密码和模式，写入的数据量可以是从零字节到 (inl + cipher_block_size - 1) 字节的任何内容。对于包装密码模式，写入的数据量可以是从零字节到 (inl + cipher_block_size) 字节的任何内容。
对于流密码，写入的数据量可以是从零字节到 inl 字节的任何内容。因此，out应该为正在执行的操作包含足够的空间。实际写入的字节数放在outl中
**/
int EVP_EncryptUpdate(
	EVP_CIPHER_CTX *ctx, 
	unsigned char *out,
	int *outl, 
	const unsigned char *in, 
	int inl
);

```

全都有了不分析了。

#### 4.3.2 mmcrypto == OpenSslCryptoUtil == AesGcmDecrypt

<p align="center">
  <img src="file-20260218112332328.png" alt="AesGcmDecrypt 1" width="780" style="max-width:100%; height:auto;" />
</p>

<p align="center">
  <img src="file-20260218112332329.png" alt="AesGcmDecrypt 2" width="780" style="max-width:100%; height:auto;" />
</p>

#### 4.3.3 nonce 与 AAD 的模拟

主要看一下 nonce 的生成方式。

```go
// aesGcmDecrypt mmtls的Aes-GCM模式解密  
func aesGcmDecrypt(recordType uint8, keys *trafficKeyPair, serverSeqNum uint32, data []byte, length uint16) []byte {  
    c, err := aes.NewCipher(keys.serverKey)  
    if err != nil {  
       return nil  
    }  
    aead, err := cipher.NewGCM(c)  
    if err != nil {  
       return nil  
    }  
    nonce := make([]byte, 12)  
    copy(nonce, keys.serverNonce)  
    xorNonce(nonce, serverSeqNum)  
    aad := make([]byte, 13)  
    binary.BigEndian.PutUint64(aad, uint64(serverSeqNum))  
    aad[8] = recordType  
    binary.BigEndian.PutUint16(aad[9:], longlink.MmtlsVer)  
    binary.BigEndian.PutUint16(aad[11:], length)  
    dst, err := aead.Open(nil, nonce, data, aad)  
    if err != nil {  
       fmt.Printf("AESGCM解密失败: %v, AAD: %X, Nonce: %X\n", err, aad, nonce)  
       return nil  
    }  
    return dst  
}
```

#### 4.3.4 实际代码里的 nonce / AAD

实际写代码时更直接一点，核心就下面几行（省略错误处理）：

```go
nonce := make([]byte, 12)
copy(nonce, keys.serverNonce)
xorNonce(nonce, seq) // 12 字节 base nonce 的后 8 字节与 seq 的大端字节异或

var aad [13]byte
binary.BigEndian.PutUint64(aad[:8], seq)
aad[8] = recordType
binary.BigEndian.PutUint16(aad[9:11], MMTLSVer)
binary.BigEndian.PutUint16(aad[11:13], length) // 密文长度

plain, err := gcm.Open(nil, nonce, ciphertext, aad[:])
```

几个自己总结的点：

- 用的是 **AES-128-GCM**，客户端和服务端每个方向各有一套 key / IV。
- nonce 是 12 字节，后 8 字节和序号异或；序号变了 nonce 就变，不会重复用同一个 nonce。
- AAD 一共 13 字节：8 字节序号 + 5 字节记录头（类型、版本、长度），这 13 字节不加密但参与认证，改一个 bit 都解不开。
- 每条记录密文 = 明文 + 16 字节 tag；再加 5 字节记录头，所以抓包看到的整条记录长度 = 明文 + 21 字节。
- 解密失败旧代码会 `fmt.Printf` 出 AAD 和 nonce，新版直接返回错误，不把中间量打出来。

## 5 ClientHello 抓包

下面是之前抓到的一条带 PSK 扩展的 ClientHello 原始字节（记录体长度 `0x016E`），字段旁边的注释是当时跟出来的：

```text
16
F1 04
01 6E  //总长
00 00 01 6A
01 //Client Hello
04 F1
02
C0 2B //Cipher Suite:见[[#sub_40FA1D0]]
00 A8 //Cipher Suite:见[[#sub_40FA1D0]]
8A 65 5C F8 4E E3 E3 05 0A FD 48 C0 8F 77 C1 3D A0 48 E1 78 16 70 0A 2C CF 38 6D 37 B5 08 19 06 //random32
69 6D D5 7B //Timestramp:1768805755
00 00 01 3A
02 //Count:2 2个数据块
00 00 00 8B
00 0F 01 //PSK Identity
00 00 00 84
02
00 27 8D 00
00 00 00 00
00 48
00 0C
07 45 8F 94 24 F8 AD 1F E6 F2 20 B9
00 69
85 A7 28 F3 E6 43 8A 62 C9 3F 82 52 8E 04 6A AD 65 CA 16 D9 E3 E6 B0 3C 13 F6 E9 B0 92 7B A6 97 00 4D 11 54 8D F0 87 C6 FF 79 D1 70 73 0B 65 67 12 A3 A5 1C FC A5 7F 94 7F 70 AC 2D BC 58 20 25 E8 95 11 02 65 E1 18 15 ED 86 FD E9 14 E9 87 22 55 C2 6B AE 26 3F 8B 44 A0 D8 AE E0 FA 37 EC 85 72 4D A9 9F 55 38 D9 A3 EE
00 00 00 A6
00 10 02
00 00 00 47
00 00 00 05 //Type
00	41
04 5A AB 48 CE FB 8A 2D DE CB 3C 08 0E 58 83 25 99 12 5E 11 4D 67 80 4A 92 C5 89 A6 2B F4 7A 4C 21 EE 03 75 DA E3 43 20 87 1E D4 FA A2 FD C3 59 29 53 6D FE 96 EF 5F 12 F9 63 2D 1C 97 A7 3F B0 2C
00 00 00 47
00 00 00 06
00 41
04 72 31 9E	81 01 28 2A 25 41 98 3C FA 26 C8 4F F6 18 AA 2B FD 4D CE D6 CA 9F C0 39 80 62 76 A1 EC E2 5D 8B F3 CE CE 60 EC CA 4D F3 C9 F0 CA 9E BE 1B 7F 4F 8A E8 EC 91 55 09 FD 35 FD B4 31 CA 29
00
00 00	00 02 //支持 1-RTT PSK
00 00 00 03 //支持1-RTT ECDH
00 00 00 04 //支持0-RTT PSK
```

[微信协议入门——原理篇 - 万物归空 - 博客园](https://www.cnblogs.com/wwgk/p/12856414.html)

<p align="center">
  <img src="file-20260218112608795.png" alt="长连接与短连接" width="780" style="max-width:100%; height:auto;" />
</p>
长连接握手成功后拿到的 ticket 和 `PSK_ACCESS` 不是摆设：后面很多普通 RPC 会走短连接（一次 HTTP POST，带 early data），长连接建链失败时也会改用短连接。新版 Go 代码补了 `ShortExchange` 和 `ShortLinkCache`，不过这次实机只验证了长连接握手，短连接目前还只有离线测试。

### sub_40FA1D0

<p align="center">
  <img src="file-20260218112608797.png" alt="sub_40FA1D0 1" width="780" style="max-width:100%; height:auto;" />
</p>

<p align="center">
  <img src="file-20260218112608801.png" alt="sub_40FA1D0 2" width="760" style="max-width:100%; height:auto;" />
</p>
这是最关键的加密套件 (Cipher Suite) 标识符。

- 定义：`0xC02B` 在 IANA 标准中对应的是`TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`。
- TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
- 拆解其安全含义：
  - ECDHE：使用椭圆曲线临时密钥交换（具备前向安全性，即即便服务器私钥泄露，历史消息也无法被破解）。
  - ECDSA：使用椭圆曲线数字签名算法进行身份验证。
  - AES_128_GCM：使用 128 位密钥的 AES 算法，并采用 GCM 模式（同时提供加密和完整性校验）。
  - SHA256：用于消息摘要和 PRF（伪随机函数）的散列算法。

## 6 实机握手记录

新版 Go 代码对着真实的 `long.weixin.qq.com:80` 跑了一次，握手能正常走完：

```text
MMTLS established: region=1 certVersion=5 ticketLifetime=604800
mmtls: read application: context deadline exceeded
```

- 服务端选的证书区域是 1，pin 版本是 5，签发的 ticket 有效期 604800 秒（7 天）。
- 握手完成后等了 30 秒，服务端没有主动推业务数据，`ReadApplication` 超时退出。这很正常：这次只做了 MMTLS 传输层握手，没有带账号 cookie、没有发业务信封，也没有登录账号。
- 抓包看服务端握手回包只有 635 字节左右，一开始还担心是不是少了数据。逐条解密对了一下，其实正好是 5 条记录：


| 服务端回包       | 总长度（字节） | 解密后（字节） | 内容                                     |
| ---------------- | -------------: | -------------: | ---------------------------------------- |
| ServerHello      |            142 |            137 | 明文，带服务端临时公钥、证书区域 / 版本  |
| Signature        |          98~99 |          77~78 | ECDSA DER 签名（70~71 字节，长度会变）   |
| NewSessionTicket |            298 |            277 | 两张 ticket，第一张 7 天、opaque 72 字节 |
| Finished         |             60 |             39 | HMAC-SHA256，32 字节                     |
| NOOP Reply       |             37 |             16 | 空长链 NOOP 的回复                       |

每条加密记录只多 16 字节 GCM tag，再加 5 字节记录头，所以整条记录长度 = 明文 + 21。握手包本来就不大，大的是登录之后的业务包，只是这次还没走到那一步。

## 参考文献

1. [[原创]mmtls的分析研究与总结-软件逆向-看雪安全社区｜专业技术交流与安全研究论坛](https://bbs.kanxue.com/thread-257942-1.htm)
2. [基于TLS1.3的微信安全通信协议mmtls介绍](https://mp.weixin.qq.com/s?__biz=MzAwNDY1ODY2OQ==&amp;mid=2649286266&amp;idx=1&amp;sn=f5d049033e251cccc22e163532355ddf&amp;scene=0&amp;key=b28b03434249256b2a5d4fdf323a185a798eaf972317ca3a47ef060d35c5cd8a4ae35715466d5bb5a558e424d20bef6c&amp;ascene=0&amp;uin=Mjc3OTU3Nzk1&amp;devicetype=iMac+MacBookPro10%2C1+OSX+OSX+10.10.5+build%2814F1713%29&amp;version=11020201&amp;pass_ticket=8lpzOjRJO3IS%2BmKcvsqRN%2FlzlWyR2q2fmKv15GKO2PPYAKDGPXDhyfntueC4bIod)
3. [公钥加密技术ECC椭圆曲线加密算法原理_哔哩哔哩_bilibili](https://www.bilibili.com/video/BV1BY411M74G/?spm_id_from=333.1391.0.0)
4. [Tencent/mars: Mars is a cross-platform network component developed by WeChat.](https://github.com/Tencent/mars)
5. [anonymous5l/mmtls: wechat mmtls protocol handshake implement](https://github.com/anonymous5l/mmtls)
6. [21.5 对称加解密函数_OpenSSL 中文手册](https://www.openssl.net.cn/docs/136.html)
7. [Openssl 对称加解密函数 - EVP_Cipher、EVP_Encrypt、EVP_Decryp 系列-CSDN博客](https://blog.csdn.net/QCZL_CC/article/details/120010268)
8. [对称加密算法AES之GCM模式简介及在OpenSSL中使用举例-CSDN博客](https://blog.csdn.net/fengbingchun/article/details/106113185)
9. [TLS/1.2和TLS/1.3的核心区别 | HTTPS有哪些不安全因素_哔哩哔哩_bilibili](https://www.bilibili.com/video/BV12X4y197Pr?spm_id_from=333.788.videopod.sections&vd_source=67359d7dddb7c4db12237b008a0f5370)
