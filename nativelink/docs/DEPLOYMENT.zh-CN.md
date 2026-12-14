# NativeLink 部署与验收

本版对接 `baby666666/test` 的 NativeRouting 1.0 基线 / 爱快 x64 3.7.27。
交付包含路由器注册服务、原生管理页面适配、Android/iOS 客户端补丁和构建工具。
路由器尚未部署，所以没有真实连接地址、激活凭证或用户签名材料。开发包不包含
已经完成移动端编译和签名的 APK/IPA。固件 BIN 与安装镜像为独立产物，不能把源码归档
上传到爱快升级页面。后台编译说明见 [固件编译](FIRMWARE_BUILD.zh-CN.md)。

## 路由器控制的三种用途

| 后台选项 | 手机自身上网 | 路由器借用手机 |
| --- | --- | --- |
| 手机使用路由器 | 经 WireGuard 到路由器 | 拒绝手机提供反向出口 |
| 路由器借用手机 | 保持手机本地 Wi-Fi/蜂窝网络 | 允许，具体来源由路由器分流规则指定 |
| 双向使用 | 手机经路由器 | 路由器发起的连接经手机本地网络 |

初始模式默认“路由器借用手机”。每台手机有独立 WG 服务接口、对端、地址和设备身份。
之后可在管理页面切换模式。运行中的客户端按30秒间隔获取新版本，网络失败时可退避；
只有核心成功加载后才回报“配置已应用”。手机主动停止、离线或系统终止连接服务时，
不能保证立即下发；后台保留目标版本与手机确认版本，重新连接时继续同步。

双向使用保留来源区分：手机新流量走 `router-wg`，从 `router-wg` 收到的新连接走
`phone-internet`，防止同一连接被送回原隧道。接入模式的 DNS 通过 WG 到路由器；
借线模式不接管手机普通流量。沿用仓库 WG MTU1360、接入TUN4064及IPv4转发范围。

## 首次使用所需部署参数

需要一个手机能访问的 HTTPS 注册服务地址，以及 WireGuard 的公网 IPv4。
当前原生导出要求 WG Endpoint 是 IPv4。HTTPS 可以使用域名与受信任证书；
内置参数不会包含爱快管理员密码。

本版注册服务默认监听 TCP **19443**。原固件的云服务防护会阻断本地 TCP9443，
因此不能把示例监听端口改回9443；本项目保留这条原有保护。外部HTTPS地址可以通过
你自己的端口映射或反向代理使用其他端口，WireGuard UDP端口仍按原生接口独立分配。

若爱快位于 NAT 后，必须将实际 WG UDP监听端口映射到相同的外部端口，
并允许注册服务HTTPS端口。原生地址规划器从 UDP50001 开始寻找可用端口，
每个独立接口使用自己的端口；不要把示例 IP192.0.2.1 当成可连接地址。
本开发版没有实现任意外部端口重映射、自动NAT穿透或公网IPv6 Endpoint。

## 路由器构建与合并

路由器服务使用 Go 标准库，不需要路由器安装 Go、Node 或 Python。
在构建电脑上运行：

```bash
NATIVELINK_GO=/path/to/go tools/build_router.sh /path/to/output
```

得到 Linux x64 静态程序及 `overlay/`。将它合并到一份新的固件源码副本：

```bash
python3 tools/stage_router.py \
  --source /path/to/NativeRouting-1.0-Formal-AI-Rebuild/source \
  --output /path/to/new-nativelink-source \
  --binary /path/to/output/nativelink
```

此步骤复制源码，不修改冻结复现包。它加入服务、管理页面和已有启动过程中的启动入口。
然后按原复现包的 AGENTS.md、docs/AI_REPRODUCE.md 执行材料更新、全新密钥构建、
宿主检查、虚拟机启动/原生升级/WG/DNS验证。只有完成这些环节才能把新固件称为
可升级的候选。不得把本开发包直接上传到爱快的固件升级页面。

部署后可在 NativeLink 页面的“首次手机接入设置”填写实际 HTTPS 地址和 WireGuard
公网 IPv4，路由器本机生成私有 CA、匹配 IP/DNS SAN 的证书并启动服务。设置与私钥
以0600权限保存在0700目录；相同请求可安全重试，既有身份不会被新设置覆盖。叶子
证书有效一年，续期时保持原 CA，路由器系统时间应正确。

使用已有证书或反向代理的部署也可手动保存 `router/settings.example.json` 到
`/etc/mnt/ikuai/nativelink/settings.json`，配置相应证书路径。使用私有 CA 时设置
`bootstrap_ca_file` 指向公开 CA 证书，不放入私钥。然后执行
`/usr/ikuai/script/nativelink_service.sh start`。没有配置文件时，启动入口会等待部署参数。

服务的公网监听只提供设备注册、配置和回执。管理操作走权限0600的本机 Unix socket，
网页通过爱快已有登录与权限检查调用原生功能，不把管理员凭据发给手机。
已有服务进程会持有状态文件锁，避免两个进程同时创建接口。

## 激活和自动连接

在路由器本机生成一份有效期24小时、初始借线模式的单次激活文件：

```bash
/usr/ikuai/bin/nativelink admin invite \
  -mode lend -expires 24h -out /private/router-bootstrap.json
```

目标目录需要事先存在并由管理员控制。文件创建为0600，命令不把凭证打印到终端。
它只允许一台安装实例注册。同一实例网络失败后重试会复用身份及接口，不重复消耗；
另一台手机使用新的激活文件。卸载/清空数据后需要新激活文件。

在后台生成绑定包时由服务私下创建对应邀请，写入预制模板并重签，即可在首次打开时
自动注册、自动领取配置。首次源码构建也可将激活文件作为私有构建输入。
通用客户端没有内置激活信息时也提供激活JSON入口；这只是领取专属配置，不需要
用户填写 WG 私钥、地址、DNS 或维护 sing-box JSON。不要把带激活凭证的文件提交
到公开仓库。批量分发时应为安装实例分别生成激活信息；本版不是无限复用的公开注册入口。

首次系统 VPN 授权需要用户确认。后续借线/接入切换复用已批准的连接能力。
手机界面保留连接与停止；用户停止后，路由器的模式修改不会强制在后台重新打开连接。

## 管理页面

先正常登录爱快后台，从“插件管理 → NativeLink 手机线路与固件编译”进入；
也可打开同一管理地址下的 `/nativelink.html`。
页面可以刷新设备列表、选择模式、重试未完成操作、撤销设备。
显示独立 WG 接口、配置确认状态和最近联系时间。状态来自实际注册表，
“配置已应用”不等同于带宽测试通过或实时 WireGuard 握手在线。

借用手机网络还需在现有分流页面为目标 VLAN、来源IP、域名或端口选择该设备的WG出口。
本服务不会擅自把所有LAN流量切换到手机。掉线后的阻断/切换继续由已有分流线路绑定规则决定。

本机管理命令也可使用：

```bash
nativelink admin devices
nativelink admin mode DEVICE_UUID access
nativelink admin mode DEVICE_UUID lend
nativelink admin mode DEVICE_UUID both
nativelink admin retry DEVICE_UUID
nativelink admin revoke DEVICE_UUID
```

撤销先使设备API凭证失效，再通过原生动作停用/移除对端和独占接口。
原生移除失败会保留“撤销处理中”，需要重试，不能显示已经完全断开。
状态文件、手机配置和私钥属于部署数据，不进入源码包。

## Android 与 iOS 构建

使用 `tools/prepare_mobile.py` 获取锁定提交并应用补丁：

```bash
python3 tools/prepare_mobile.py --workdir /path/to/mobile-work --platform both
```

Android 按 `mobile/android-build.md` 构建并用自己的APK签名。
iOS 按 `mobile/ios-build.md` 设置自己的 Bundle ID、App Group、开发团队及主App/
Packet Tunnel Extension签名，再在macOS/Xcode构建、导出IPA。用户已有VPN开发者签名
可以用于这一步；本次没有索取或保存证书私钥。客户端和 libbox 必须一起固定为1.14.7，
不能把最新dev分支配旧核心。

## 真机验收清单

上线前需要实测：首次自动注册；重复开启不新增接口；手机切Wi-Fi/蜂窝；锁屏后台；
三用途互切；借线TCP与UDP流量；接入DNS走路由器；手机主动停止；路由器撤销；
路由器重启；注册中断恢复；过期激活拒绝；原有分流和断线策略保持。
对iOS尤其需要验证Packet Tunnel扩展在无TUN借线模式和切换后的网络设置清理。

宿主单元测试、JSON格式校验及补丁检查都不能代替这些真机与固件验收。
