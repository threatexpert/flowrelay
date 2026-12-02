# FlowRelay

FlowRelay 是一个可嵌入的 Go 库。它用 gVisor 接收三层 IP 包，把 TCP 流和 UDP 数据报交给应用指定的出口。每个 Session 独立持有协议栈、连接、在途握手和失败缓存。应用可同时运行多个实例。

模块路径为 `github.com/threatexpert/flowrelay`，Go 版本见 go.mod。

## 接入一个 VPN

```go
import (
    "context"

    "github.com/threatexpert/flowrelay"
    "github.com/threatexpert/flowrelay/device"
    "github.com/threatexpert/flowrelay/socks5"
)

func startVPN(ctx context.Context, dev, proxy string, rejectIPv6 bool) (*flowrelay.Session, error) {
    out, err := socks5.New(proxy)
    if err != nil {
        return nil, err
    }
    link, err := device.Open(dev, 1400)
    if err != nil {
        return nil, err
    }
    session, err := flowrelay.Start(ctx, flowrelay.Config{
        Link: link, Outbound: out,
        RejectIPv6: rejectIPv6,
    })
    if err != nil {
        link.Close()
    }
    return session, err
}
```

停止时调用 `session.Close()` 等待资源释放。Windows 使用和应用同架构的 Wintun DLL。macOS 可通过设备的 `Name()` 取得实际 utun 名称。Linux 可用 `tun://gonc0`。接口地址、系统路由、DNS、权限与断线保护由宿主应用配置。

使用内置 TUN 设备时，宿主可以监听 `session.LinkFailure()`。设备读写永久失败时该通道送出一次错误，宿主可以提示用户重新连接。正常关闭会关闭通道，接收时应检查 `ok`。设备故障后仍由宿主调用 `Close()` 并处理系统路由。

### Android VpnService

Java 将 `ParcelFileDescriptor.getFd()` 返回的编号传给 Go，并保证 `OpenBorrowedFD` 返回前这个描述符一直打开。Go 在调用内复制描述符。复制件与原件共享非阻塞状态，运行期间由 Go 读写 TUN。Java 继续通过 `ParcelFileDescriptor.close()` 关闭原件。以下示例接收已配置好的出口。

```go
func startAndroidVPN(ctx context.Context, fd int, out flowrelay.Outbound) (*flowrelay.Session, error) {
    link, err := device.OpenBorrowedFD(fd, 1400)
    if err != nil {
        return nil, err
    }
    session, err := flowrelay.Start(ctx, flowrelay.Config{
        Link: link, Outbound: out,
    })
    if err != nil {
        link.Close()
    }
    return session, err
}
```

启动成功后，`session.Close()` 等待读包退出并关闭 Go 的副本。在 Linux 和 Android 上，已有独占描述符需要移交时也可用 `device.Open("fd://N", mtu)`，成功后由设备关闭，失败时由调用方关闭。

## 上游与转发

- 内置 SOCKS5 出口支持用户名密码、IPv4/IPv6 TCP CONNECT 和 UDP ASSOCIATE。默认连接代理为 5 秒，命令握手另有 21 秒，调用方更短的 deadline 优先。UDP 控制 TCP 结束会关闭 UDP 关联。为了让卡住的关联可以结束，新库也为 UDP 协商设置了握手期限。
- 默认等待上游连接成功后再向客户机发送 SYN-ACK。上游失败回 RST，单实例最多 2048 个在途请求。相同四元组和初始序列号的失败 SYN 共用 30 秒、4096 项的 FIFO 缓存。省略 `DeferredTCP` 或传空配置都会开启延迟握手。要显式切回本地先握手，设置 `DeferredTCP: &core.DeferredTCPConfig{Disabled: true}`。直接使用 `core.Open` 的处理器在默认模式下须实现 `adapter.TCPConnector`。
- `RejectIPv6` 默认为 `false`，独立控制 IPv6 TCP/UDP 本地拒绝。策略在 IPv6 扩展头及重组处理后生效，使用 gVisor 的 RST 和 ICMPv6 拒绝回复。
- `socks5.New` 验证地址后可传给 `session.SetOutbound`。已有 TCP、UDP 关联、在途拨号及失败缓存保持原状。应用自行协调 DNS 出口切换与失败回滚。
- 自定义出口实现 `flowrelay.Outbound`。源和目标均为客机原始地址。TCP 拨号在上游真正就绪后返回；两种拨号都需响应 context 取消。成功返回的连接由 session 接管。
- 对于 VMware 网关，可将 gVisor `channel.Endpoint` 作为 Link，继续由应用处理以太网、ARP、DHCP、FakeIP、DNS、HTTP CONNECT 和加密出口。通过 Config.ServeTCP / ServeUDP 可接管已建立的流，使用 `RelayTCP` / `ForwardUDP` 走默认转发。回调应在流处理结束时返回；连接级强制断开使用当次 `guest.Abort`。
- 给某台 VM 更换整个出口时，先准备好新实例，暂停这台 VM 的入包并停止旧链路的常规发送，再调用旧实例的 `CloseWithReset(flush)`。flush 把队列里的包实际写回虚拟网卡，确保客机收到旧连接的 RST。正常切换应在旧实例的父 context 取消前执行。租约和 FakeIP 表由 VM 会话持有，可以跨实例保留。

### 从应用直接连接 VM 服务

网关应用可以通过已有 Session 直接拨到 VM，无需监听宿主机端口。第一个地址是 VM 能回包的网关内侧 IP，第二个是 VM 的服务地址。

```go
gateway := netip.MustParseAddr("10.0.0.1")
target := netip.MustParseAddrPort("10.0.0.2:443")

conn, err := session.DialGuestTCP(ctx, gateway, target)
if err != nil {
    return err
}
defer conn.Close()
// 通过 conn.Read 和 conn.Write 与 VM 服务通信。
```

UDP 调用 `session.DialGuestUDP(ctx, gateway, target)`，返回的 `net.Conn` 每次写入发送一个数据报，每次读取接收一个数据报。两种协议的拨号 context 都只控制连接建立，连接上的 I/O 超时由调用方通过 deadline 设置。关闭 Session 会中断这些连接和在途拨号。每个直拨 UDP socket 占用一条 `MaxUDPFlows` 额度，直到调用方或会话关闭它。可用 `errors.Is(err, flowrelay.ErrUDPFlowLimit)` 判断额度是否已满。

### 将宿主机端口映射到隔离 VM

假设 VM 的 IP 是 `10.0.0.2`，应用网关在 VM 网络里的地址是 `10.0.0.1`。下面在宿主机回环地址上同时监听 TCP 和 UDP 的 8443 端口，两者都映射到 VM 的 443。调用方需要导入 `net/netip`。

```go
func mapGuest443(ctx context.Context, session *flowrelay.Session) (tcp, udp *flowrelay.PortMapping, err error) {
    listen := netip.MustParseAddrPort("127.0.0.1:8443")
    gateway := netip.MustParseAddr("10.0.0.1")
    target := netip.MustParseAddrPort("10.0.0.2:443")

    tcp, err = session.MapTCP(ctx, listen, gateway, target)
    if err != nil {
        return nil, nil, err
    }
    udp, err = session.MapUDP(ctx, listen, gateway, target)
    if err != nil {
        tcp.Close()
        return nil, nil, err
    }
    return tcp, udp, nil
}
```

宿主程序连接 `127.0.0.1:8443` 即可使用对应协议。映射通过该 Session 的 gVisor 栈直达 VM，客机看到的来源是 `10.0.0.1` 和临时端口。对基于以太网的网关，应用需要把包送到 VM，并将 VM 发往这个网关地址的回包交给同一个 Session。客机主动出网仍走已有的 `Outbound`。

监听地址传端口 `0` 可自动选端口，通过映射句柄的 `Addr()` 读取。单独调用句柄的 `Close()` 会释放监听端口，中断该映射的连接并等待清理结束。取消传入的 context 或关闭 Session 也会停止映射。每个 UDP 客户端地址与端口组合各占用一条关联，计入该 Session 的 `MaxUDPFlows` 和 `UDPStats()`。空闲时间使用 VM 目的端口对应的 `SetUDPIdleTimeout` 配置。

### UDP 容量与诊断

每个 Session 默认最多同时接纳 1024 条 UDP 流，可在启动时设置 `Config.MaxUDPFlows`。零值选择默认值，负值会使启动失败。额度包括正在建立上游关联的流，也适用于自定义 `ServeUDP`。达到上限时已有流继续转发，新流可在名额释放后重试。`session.UDPStats()` 返回当前占用 `Current`、历史峰值 `Peak` 和因满额拒绝的累计次数 `Rejected`。同一源地址、源端口、目标地址和目标端口上的后续 UDP 数据报可复用现有流。

产品可在 `ServeUDP` 中为单条流创建子 context，再把它传给 `ForwardUDP`。主动取消这个 context 会结束该流的转发。`ServeUDP` 返回并完成流清理后，名额可供新流使用。客户机仅关闭自己的 UDP socket 时，TUN 侧通常没有可以据此立即回收的协议通知。FlowRelay 空闲回收时，内置转发会解除两端的阻塞 I/O，`ForwardUDP` 正常返回 `nil`。客机应用自己的 UDP 读取仍由它设置的 deadline 控制。

`ForwardUDP` 从上游 UDP 关联建立成功时开始计时，所有目的端口默认双向空闲 60 秒后回收。每条已建立的流使用一个定时器。任一方向成功转发数据报都会更新最后活动时间，定时器唤醒后根据这个时间决定续期或回收。应用可在启动前调用 `cfg.SetUDPIdleTimeout(port, duration)` 覆盖指定目的端口的空闲时间。传零恢复默认值，负数返回错误。每个 Session 保留自己的设置。直接接管 UDP 收发的自定义处理器管理自己的空闲时间；将收到的 context 传给 `ForwardUDP` 可以使用当前 Session 的策略。

透明 IPv4 Echo 请求可能由本地协议栈应答。验证代理出口时应通过该出口进行实际的 TCP 或 UDP 请求。

## 验证

```sh
go test -shuffle=on -count=20 ./...
go test -race ./...
go vet ./...
```

测试使用内存 IP 链路和本地 SOCKS5 服务，可验证客户机实际收到的报文、并行实例、现有连接在热切后的出口，以及复位时的投递顺序。Linux 的 FD 生命周期用无特权 socketpair 验证。真实网卡、路由恢复、VMware、Android VpnService 和持续负载需要在各产品集成时实测。

## 收发路径与兼容边界

Windows 和 macOS 直接把网卡读入 gVisor 引用计数缓冲区。协议栈持有旧包时，后续收包使用独立缓冲区。短包仍可能占用一个 MTU 档位的缓冲区；压力测试应同时观察峰值内存。Linux 和 Android 使用 Go 文件轮询器读取非阻塞 TUN，接入协议栈才启动收包协程。写包时用一次 writev 提交同一 IP 包的各段。

SOCKS5 为每条 UDP 关联保留目的地址头与发送缓冲，并发写同一关联时在底层写操作完成后才允许复用。缓冲会保留到关联释放。可分别测量原路径与新路径的时间和分配：

~~~sh
go test -run '^$' -bench BenchmarkUDPWriteTo -benchmem ./socks5
go test -run '^$' -bench BenchmarkNativeIngress -benchmem ./device
go test -run '^$' -bench BenchmarkForwardUDPRoundTrip -benchmem -count=6 .
~~~

网卡收包基准适用于 Windows 和 macOS。UDP 往返基准使用两个内存 gVisor 协议栈和本地 SOCKS5 代理，分别测量 64 字节、1200 字节报文在单请求和 16 个请求在途时的结果。一次操作包含一个请求和一个回复。整机吞吐和 CPU 需要结合实际网卡、上游和流量分布测量。

gonc-gui 接入时应继续由自己的包装层处理单实例、日志和 DNS 更新。Windows 设备使用 wireguard/tun 的默认适配器类型，创建名由调用者指定；需在已有安装上验证接口识别。原公开 AAR 若另有使用 HTTP 等代理 URL 的调用方，可显式提供对应 Outbound。旧模式的 SOCKS5 拨号也应核对慢代理握手时限。

## 协议与实现

FlowRelay 使用 gVisor 处理 IP 与传输层协议。Windows 和 macOS 通过 WireGuard 的 tun 包打开设备。可选的 SOCKS5 子包按 RFC 1928 实现地址编码、CONNECT 和 UDP ASSOCIATE，用户名密码协商使用 RFC 1929。各依赖使用各自的许可证。[gVisor](https://github.com/google/gvisor) · [WireGuard Go](https://git.zx2c4.com/wireguard-go/) · [RFC 1928](https://www.rfc-editor.org/rfc/rfc1928) · [RFC 1929](https://www.rfc-editor.org/rfc/rfc1929)

gonc-gui 可把本地 SOCKS5 监听地址交给这个子包。GuestGate 可实现 Outbound 并复用其现有的 HTTP CONNECT 和 GONC 加密 SOCKS5 客户端。普通 HTTP CONNECT 用于 TCP。GONC 的身份验证与 UDP 加密由对应的出口负责。项目代码使用 MIT 许可，见 [LICENSE](LICENSE)。
