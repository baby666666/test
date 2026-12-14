# NativeLink iOS 源码补丁与构建

## 日常生成安装包：复用定制模板

路由器后台的“固件与 App 安装包”提供独立的 Android / iOS 目标。日常流程复用已经
编译过的 NativeLink 定制模板，注入 `router-bootstrap.json` 后重新签名；无需每台
手机都重新编译核心。普通官方客户端没有本项目自动注册与模式控制逻辑，不能替代
定制模板。实际 APK/IPA 模板与编译结果以同批产物和构建报告为准。

模板必须包含 `nativelink-template.json`，其中 `template_protocol` 为
`nativelink-bootstrap-v1`，`supports_router_ca` 为 true，并记录锁定核心与客户端
提交。Android 两项资源位于 APK 的 `assets/`；iOS 位于唯一主 App bundle 根目录。
模板本身不含真实地址或邀请；其哈希、marker、来源和签名布局在打包机本地注册。

绑定包写入路由器已经配置的 HTTPS IP/域名、端口、单次邀请和可选 `ca_pem`。
一个绑定包只激活一台新手机；安装包应私下交付。路由器未部署时生成通用待激活包，
没有虚构默认服务器。IP 地址仍需证书包含匹配 IP SAN；可选 CA 仅适用于该路由器
连接，证书/主机名校验不被关闭。后续手机配置、模式同步使用同一受限 CA。

打包机只使用本机签名材料。iOS 主 App 与 Packet Tunnel Extension 的描述文件、
Bundle ID、App Group、共享 Keychain 和 Network Extension 权限必须匹配；不支持
通过改任意 Bundle ID 来假装签名完成。签名与安装包校验成功不代表已完成真机联网。
下面的 SDK/编译步骤用于**第一次创建或更新模板**，不是每次写入路由器地址都要执行。


## 本次交付范围

`ios.patch` 针对官方 Apple 客户端提交
`47bb90d8fd129e6872772fc70e9f401ef62f41b4`，对应 sing-box 核心
`v1.14.7` / `36c518d82febfc36a2ce65ab5557ab14948e9afa`。

本目录是源码和构建入口。实际 Xcode 编译、IPA 签名和 iPhone/iPad 真机状态分别以
同批模板报告、移动打包报告和设备报告为准；脚本和静态检查不是这些环节通过的证明。
首次编译需要 macOS/Xcode，后续按 [预制模板流程](PREBUILT-TEMPLATES.zh-CN.md)
只写入接入信息并重签，不重新编译核心。当前可靠签名后端使用 Mac 原生 codesign
分别签署 App/Packet Tunnel 扩展并严格验证；Linux 签名服务会明确报告不可用。

## 已实现的流程

首次打开可自动读取包内 `router-bootstrap.json`，也可粘贴路由器生成的激活 JSON。
客户端先将随机 UUID 和 32 字节设备秘密保存到共享 Keychain，再调用注册接口。
相同身份重试可恢复丢失的响应。服务器返回的 JSON 经 `LibboxCheckConfig` 校验后
保存为托管的本地 profile，并调用既有系统 VPN 安装、启动流程。

运行中的 Packet Tunnel Extension 每 30 秒读取服务器配置，支持 `access`、`lend`、
`both`。网络错误退避为 30、60、120、240、300 秒，保留上次已应用的配置；网络恢复后
继续同步。新配置先校验，原子保存，再通过既有 `serviceQueue` 重载核心；仅在重载
成功后确认版本。失败会恢复旧文件并尝试恢复旧核心，恢复也失败则停止本次隧道。

借线模式不包含 sing-box TUN inbound。iOS 仍需要 Network Extension 维持后台进程，
因此创建一个不含默认路由、DNS 覆盖或系统代理的 NE 接口。切换到借线模式时会清除
此前手机上网模式的系统路由，避免旧的全局 TUN 路由残留。**这个行为仍需真机验证**。

手机端保留停止按钮。停止意图先持久化，再关闭 On Demand 和隧道；旧请求不能重启
已停止的连接。收到 401/410 后，按本次请求的设备身份和更新代次核对再停用；旧请求
不能误停用重新激活后的新身份。重新激活是用户主动操作，会生成新 UUID 和秘密；
不能让路由器上已撤销的身份复活。

凭证使用主 App/Extension 共用的 Keychain access group，访问级别为
`AfterFirstUnlockThisDeviceOnly`。状态使用进程间文件锁，配置/状态原子写入，并使用
首次解锁后可访问的文件保护等级。HTTPS 请求不接受重定向，不使用共享 Cookie、
URL 凭据仓库或缓存；响应限制为 512 KiB，超时 20/30 秒。日志不输出激活信息、
设备秘密、服务器返回体或配置内容。

## 源码位置

| 内容 | Apple checkout 中的路径 |
| --- | --- |
| 首启、连接、停止、重新激活 | `SFI/NativeLinkView.swift` |
| 协议、HTTPS、Keychain | `Library/NativeLink/NativeLinkProtocol.swift` |
| 持久状态、托管 profile、注册 | `Library/NativeLink/NativeLinkStore.swift` |
| 扩展内同步、回滚、确认 | `Library/NativeLink/NativeLinkProfileUpdater.swift` |
| 生命周期和无 TUN 模式路由清理 | `Library/Network/ExtensionProvider.swift`、`ExtensionPlatformInterface.swift` |
| App Group/Keychain 权限 | `SFI/SFI.entitlements`、`Extension/Extension.entitlements` |

项目已经使用 Xcode 的 `PBXFileSystemSynchronizedRootGroup`：`SFI/` 属于 SFI target，
`Library/` 属于 Library framework target，新增文件会自动纳入对应 target。补丁将 SFI
应用名称改为 NativeLink；默认包名是必须替换的 `net.example.nativelink`。SFI 仅嵌入
Packet Tunnel Extension，移除了不需要的分享、文件提供器、Widget 和 Siri 扩展入口。
源码仍保留其他上游 target，本次构建范围仅为 SFI。

## 首次编译模板的 Mac 准备

需要与官方 v1.14.7 构建一致的 Go 1.26.11、Xcode 27 / iOS SDK、Git、Make、Python 3，
以及网络访问以取得 Go 与 Swift Package Manager 依赖。核心和 Apple 客户端都要固定
到上述提交，不能将新的 `dev` 客户端搭配 1.14.7 核心。

```bash
git clone --branch v1.14.7 --depth 1 https://github.com/SagerNet/sing-box.git sing-box
git -C sing-box submodule update --init --recursive clients/apple
git -C sing-box/clients/apple apply /absolute/path/to/ios.patch
```

构建脚本会在输出目录复制一份 Go 工具链，再对这份副本执行官方
`.github/patch_go_for_ios.sh`，不会修改系统 Go 安装。之后运行官方 `make lib_install`
和 `go run ./cmd/internal/build_libbox -target apple -platform ios/arm64`，再将生成的
`Libbox.xcframework` 放进客户端 checkout，构建、导出 SFI。

也可通过 `--prebuilt-core-dir /absolute/official-ios-core` 复用同一固定提交的官方
iOS arm64 核心。下载 ZIP 的大小、SHA-256、Actions ID 与内部 framework 布局均
由 `core_prebuilt.py` 核对；此时跳过核心和 Go 工具链副本构建，仍实际运行 Xcode
编译 NativeLink 主 App 与 Packet Tunnel Extension。构建报告明确记录核心来自
官方预编译依赖，不声称在该次构建中重新编译了核心。

## 自有签名与固定模板身份

例如使用 `com.yourcompany.nativelink`，需在同一 Apple Developer Team 中配置：

| 目标 | 标识/能力 |
| --- | --- |
| 主 App | `com.yourcompany.nativelink`，Network Extensions / Packet Tunnel、App Groups、Keychain Sharing |
| Packet Tunnel Extension | `com.yourcompany.nativelink.extension`，相同能力 |
| App Group | `group.com.yourcompany.nativelink` |
| 共享 Keychain group | `$(AppIdentifierPrefix)com.yourcompany.nativelink.nativelink` |

Keychain 前缀使用实际 provisioning profile 的 AppIdentifierPrefix，不假定它与 Team ID
总是相同。证书、私钥和描述文件由自己的 Mac/Xcode 管理，不放入仓库或激活 JSON。
调试/Ad Hoc 安装需要目标设备已包含在相应描述文件里。普通的重签工具只有同时正确
签署主 App、Packet Tunnel Extension 和对应权限，才可能安装运行。

```bash
export NATIVELINK_TEAM_ID=YOURTEAMID
export NATIVELINK_BUNDLE_ID=com.yourcompany.nativelink
# 可选：把这个私有激活文件嵌入本次安装包。
export NATIVELINK_BOOTSTRAP=/private/path/router-bootstrap.json
# debugging 为开发安装；release-testing 为 Ad Hoc 分发。
export NATIVELINK_EXPORT_METHOD=debugging
bash /absolute/path/build-ios.sh \
  /absolute/path/sing-box \
  /absolute/path/sing-box/clients/apple \
  /absolute/path/native-ios-build
```

脚本默认使用已安装的签名材料。需要 Xcode 使用已登录的开发者账号自动创建/更新
描述文件时，可显式设置 `NATIVELINK_ALLOW_PROVISIONING_UPDATES=1`。归档位于
`OUTPUT_DIRECTORY/NativeLink.xcarchive`，成功导出后 IPA 位于 `OUTPUT_DIRECTORY/export/`。
脚本不上传 App Store、TestFlight 或 GitHub。未设置激活文件时，安装包显示待激活界面。
激活文件在构建期间复制进 SFI 资源目录，结束后移除，且此文件被 Git 忽略。

上游图标资源仍被保留；正式发行前应换成自有 NativeLink 图标并完成品牌与签名检查。
分发修改过的 GPL 程序时，应同时提供本补丁及相应完整源码/构建信息。

## 本次实际检查与剩余验证

已对新增 Swift 文件及修改的 ExtensionProvider、ExtensionPlatformInterface 进行
tree-sitter Swift 语法解析，没有语法错误节点；检查了 plist/entitlements XML、Xcode
OpenStep 项目结构、target 对应目录、补丁空白错误与构建脚本 Bash 语法。
**这些检查不是 Swift 类型检查、Xcode 编译、代码签名或真机网络验证。**

后续必须在实际签名设备上完成：首次 VPN 授权；注册响应丢失后的幂等恢复；
三个模式逐项切换及真实 IPv4 TCP/UDP 流量；手机锁屏、后台、Wi-Fi/蜂窝切换；
API 暂时不可用时保留旧配置；撤销停止；手动停止后不被轮询/On Demand 重启；
重新激活后旧 401/410 响应不影响新身份；只有核心成功应用才上报 ACK。
“已连接”表示系统 VPN 扩展已运行，不能替代路由器端握手、出口可用性与吞吐测试。

官方构建依据：

- [核心 libbox 构建程序](https://github.com/SagerNet/sing-box/blob/v1.14.7/cmd/internal/build_libbox/main.go)
- [官方 Go/iOS 构建流程](https://github.com/SagerNet/sing-box/blob/v1.14.7/.github/workflows/build.yml)
- [官方 iOS Go 修正](https://github.com/SagerNet/sing-box/blob/v1.14.7/.github/patch_go_for_ios.sh)
- [对应 Apple 客户端](https://github.com/SagerNet/sing-box-for-apple/tree/47bb90d8fd129e6872772fc70e9f401ef62f41b4)
