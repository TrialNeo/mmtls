# mmtls (Go)

基于 Go 的 MMTLS 协议实现，面向 Linux 4.1.13.26 原生配置。原始仓库只完成了长连接握手的前半段并用 hex 打印服务端返回的密文；本版本补齐了 Rust 实现的 MMTLS 传输层能力，同时保留原有按消息命名的文件结构与 `GuBuffer` 构建风格。

## 已实现能力

- **记录层**：5 字节记录头（`MMTLSVer = 0xF104`），AES-128-GCM，序号异或 nonce，`seq || 记录头` 作为 AAD，握手/应用方向独立序号与密钥对。
- **握手**：每次握手两把全新 P-256 ECDH 密钥（key id 5/6），服务端选中后按 id 取私钥；共享坐标固定 32 字节（保留前导零）；ServerHello 结构严格解析；按证书版本（5/1000）选择内置 ECDSA pin 验签；常量时间校验服务端 Finished HMAC；派生 `PSK_ACCESS` 与 1–4 个 ticket。
- **长连接会话** `Session`：`Dial` 完成完整握手、Finished、NOOP 与 NOOP 回复校验；`SendApplication` 单记录发送；`SendFragmentedApplication` 为 128 KiB 贴图类载荷按记录分片并原子预留序号；`ReadApplication` 解密并重组长链帧，跨 TCP 分片/跨 MMTLS 记录/单记录多帧均支持，超时或取消时保留半条记录。
- **短连接**：`ShortSession { AccessPSK, Ticket }` + `ShortExchange` / `ShortExchangeRaw`。构造 PSK early-data ClientHello、加密 extensions 与 route、认证响应 ServerHello/Finished/Data/Close，通过可注入的 `*http.Client` 发出。
- **Ticket 缓存** `ShortLinkCache`：按 host 缓存；普通请求复用 `min(lifetime-60s, 1h)`；call 请求额外要求单调钟与墙上时钟都小于 15 分钟；失败后调用方 `Invalidate`，缓存只保存副本并在替换/失效时擦除。
- **安全边界**：host 仅接受 `.wechat.com` / `.weixin.qq.com` 合法 DNS 名；短连接路径白名单（含精确匹配列表）；raw RPC 路径规则；HTTP 只接受 200，拒绝重定向（默认客户端不走代理）；接收预算、deadline、序号溢出、pending 缓冲、明文上限全部检查；导出的对称流量密钥、PSK、ticket 在 `Close` / `wipe` / `Wipe` 时清零，不透明的 ECDH 私钥对象置空后交给 GC。
- **既有 API**：`NewMMTLS`、`ClientHello`、`ReadClientHello`、`ClientFinish`、`ClientNoop` 保留，但现在返回 `error`；`SessionTickets` 类型改为导出的 `[]Ticket`；原先硬编码的单个 `ServerEcdh` 由按证书版本选择的 pin 取代。`main.go` 已改为使用 `Dial` 的示例。

## 快速使用

```go
options := &mmtls.Options{Timeout: 30 * time.Second}
session, err := mmtls.Dial(ctx, "long.weixin.qq.com", options)
if err != nil {
	return err
}
defer session.Close()

// 长连接：发送/接收长链帧（payload 是业务明文，MMTLS 只负责传输加密）
err = session.SendApplication(ctx, command, sequence, payload)
packet, err := session.ReadApplication(ctx)

// 短连接：用长连接握手签发的 ticket + access PSK
short, err := session.ShortSession()
plain, err := mmtls.ShortExchange(ctx, nil, short, "short.weixin.qq.com",
	"/cgi-bin/micromsg-bin/heartbeat", requestBody)
```

`Options.ReceiveBudget` 限制握手阶段接收总量以及后续单个长链帧最大 payload，默认 `MaxMessageBytes`（16 MiB）。`ShortExchange` 的 `client` 传 `nil` 时使用内置无代理、不跟随重定向的客户端；自定义 `*http.Client` 的 `Transport` 会被沿用，但重定向策略会被强制覆盖为拒绝。

业务信封（账号 cookie、会话密钥、CGI 加密与校验）不在本包范围内；`ShortExchange` 返回的是 MMTLS 解密后的业务信封字节，需由上层按微信业务协议继续处理。

## 测试

```bash
gofmt -l mmtls main.go utils/GuBuffer/Packet.go
go vet ./mmtls
go test ./mmtls
go test -race ./mmtls
```

单元测试全部离线：包含 Rust 实现同源的公开 MMTLS 记录向量、P-256 前导零共享密钥向量、长链帧分片/合片与坏长度、128 KiB 分片序号、独立的合成 MMTLS 服务端（net.Pipe）完整握手 + 双向应用数据、篡改签名/Finished 拒绝、短连接 early-data 往返与响应篡改拒绝、路由/host 校验、ticket 缓存时限、半条记录超时保留。

## 实机验证记录

2026-12-31 在本机运行 `main.go` 对真实 `long.weixin.qq.com:80` 做了一次长连接探测：

```text
MMTLS established: region=1 certVersion=5 ticketLifetime=604800
mmtls: read application: context deadline exceeded
```

即：TCP 连接、ClientHello、ServerHello 证书 pin 验签、tickets/PSK 派生、服务端 Finished 校验、Client Finished、NOOP 发送与服务端 NOOP 回复校验均通过，拿到 7 天 ticket；随后 30 秒内服务端没有主动推送业务帧，按预期超时退出。该次探测没有发送账号业务信封、没有登录账号，也没有实机验证短连接 `ShortExchange` 与业务收发；这些部分仍仅由离线合成测试覆盖。
