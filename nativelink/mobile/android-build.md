# NativeLink Android：构建与验证状态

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


## 交付状态

本文件描述针对官方 SFA 1.14.7 的源码补丁及构建配方。源码检查、实际 SDK 编译、
安装包签名与真机验证是独立环节，是否完成以同批 `TEMPLATE-BUILD.json`、移动打包
报告及设备报告为准。源码目录本身不包含手机安装包，不用静态语法检查代替 Kotlin
类型检查或 Gradle 编译，也不用签名工具成功退出代替真实手机连接验证。

推荐使用 [预制模板流程](PREBUILT-TEMPLATES.zh-CN.md)：首次编译无地址模板，后续在
路由器后台写入接入地址和激活信息后重签。`build_mobile_template.py` 会使用全新固定
提交工作树，并通过 `-PnativeLinkTemplate=true` 生成未签名基础 APK；普通 release
构建仍保留发布签名配置。未签名模板不是可直接安装的成品。

## 固定版本

- 核心：`SagerNet/sing-box@v1.14.7`，提交
  `36c518d82febfc36a2ce65ab5557ab14948e9afa`。
- Android 客户端：`SagerNet/sing-box-for-android`，提交
  `f8d872366f15945f2bde7ebd2f8c47079ff36494`，对应核心的 `clients/android` 子模块。
- 补丁：本目录的 `android.patch`。在以上 Android checkout 根目录运行
  `git apply /absolute/path/to/android.patch`。
- 不要把当前 `dev` 分支与 1.14.7 的 `libbox.aar` 混用。

## 实现行为

应用名为 **NativeLink**，默认 application ID 为
`com.nativerouting.nativelink`。构建时可传
`-PnativeLinkApplicationId=com.yourorg.nativelink`；不允许使用原版 SFA 的
`io.nekohasekai.sfa`，避免覆盖原版应用。

首启读取可选激活文件；没有文件时明确显示“未部署”，提供激活 JSON 输入框。
激活后自动注册、领取完整配置、请求系统 VPN 授权并启动服务。默认方向由路由器设置，
通常为 `lend`；路由器可在运行期间下发 `access`、`lend`、`both`。无论当前配置是否有
TUN，均采用 `VPNService` 并在首次连接时取得系统授权，以支持后续方向切换。

UUID 与 32 字节随机 secret 在首次 POST 前用 Android Keystore 的 AES-GCM 密钥加密，
以 AtomicFile 保存到 `noBackupFilesDir/nativelink/state.enc`。相同邀请的失败重试
复用身份。撤销或认证失效后，用户明确提交新激活信息才创建新身份。

托管配置为本地 profile，保存在应用私有的 no-backup 目录，不使用公开订阅链接。
请求要求正常 HTTPS 证书/主机名验证，禁用重定向和明文 HTTP，连接及读取超时各 10 秒，
读取循环另有 30 秒截止检查，响应最大 1 MiB。控制请求绑定非 VPN 网络；无可用物理
网络时保留原配置等待下次刷新。私密令牌、邀请和完整配置均不会写入新增代码的日志。

运行时每次刷新结束后等待最多 30 秒再获取配置；实际周期还包括请求和应用配置耗时，
Android 休眠或无网络时不保证准时。新配置先通过 libbox 校验、原子写入，再由服务持有者
直接调用核心的 `startOrReloadService`，不递归调用 command-client 的 reload。
只有核心成功返回并保存 applied revision 后才发送 ACK；ACK 响应也要求
`acknowledged: true`。revision 作为不透明的 64 位十六进制版本，不重新推导 JSON hash。

核心重载失败会尝试恢复上一份配置；恢复失败则停止，不确认新版本。
`access/both` 切到无 TUN 的 `lend` 后，关闭 Android 原始 ParcelFileDescriptor，撤掉
旧 VPN 路由；新 TUN 创建成功后也释放前一 PFD。依据是 libbox OpenInterface 对原始
FD 执行 `dup`，Go 核心只负责关闭副本。切换失败回滚到无 TUN 配置时同样清理旧 PFD。

手动停止同时关闭轮询并持久化停止状态；包括正在连接阶段，不循环启动。
后台 401/410 会停止并要求新邀请；旧请求完成时先检查协程取消及本次 DeviceID，
再在 Store 持锁核对身份，避免误撤销重新激活的设备。系统“始终开启 VPN”由 Android
设置控制；用户强制停止、省电策略和设备无网络仍会影响恢复能力。

界面的“服务运行中”仅表示核心启动成功，不替代 WireGuard 握手、出口可达性或借线
实测；路由器端应分别显示 desired/applied revision 和实际链路状态。

## 激活文件的确切位置

在独立 Android checkout 中：

```text
app/src/main/assets/router-bootstrap.json
```

在 sing-box 核心子模块目录结构中（供打包脚本写入）：

```text
clients/android/app/src/main/assets/router-bootstrap.json
```

文件格式见 `../docs/API.md`。源包不包含真实路由器地址或邀请；应用也没有默认公网服务器。
首次源码构建可以将激活文件放在上述路径；日常绑定包直接向已编译模板注入同名资源并重签。
复用的基础模板必须不含该文件，且该文件已加入 `.gitignore`。
一个内置单次邀请的 APK 只能激活一个新设备；多设备应使用各自的邀请或在 UI 中输入。
激活 JSON、签名证书和密钥不应提交到 Git。

## 首次编译模板所需工具

- Go 1.26.11；核心官方 `make lib_install` 安装 gomobile/gobind v0.1.13。
- **OpenJDK 17**：1.14.7 的 libbox Android 构建程序明确检查该版本。
- Android SDK：compileSdk 37、compileSdkMinor 1；安装对应 SDK 平台与 build-tools。
- Android NDK 28.0.13004108（r28）。
- 官方 Gradle wrapper 9.7.0；Android Gradle Plugin 9.3.1；Kotlin 2.4.10。
- 全部 Gradle/Maven/Go 依赖及子模块可下载的网络环境。
- 自己的 Android 发布签名 keystore。

首次模板也可复用固定提交的官方四 ABI libbox AAR，再使用官方 `merge_aar` 合并。
入口为 `build_mobile_template.py --prebuilt-core-dir /absolute/official-android-core`；
每个下载 ZIP 的文件名、大小、SHA-256 和官方 Actions ID 固定在 `core_prebuilt.py`，
缺失或不匹配会失败。该路径仍实际执行 NativeLink 的 Gradle/SDK 编译，不把官方
客户端 APK 当作定制模板。详细输入来源和命令见预制模板说明。

NativeLink 最低 Android API 为 24（Android 7），包括源码中的 legacy flavor。

## 构建步骤

先获取、固定核心与 Android 子模块，并对 Android 子模块应用补丁。以下命令在核心根目录：

```bash
git checkout v1.14.7
git submodule update --init --recursive clients/android
git -C clients/android apply /absolute/path/to/android.patch
make lib_install
go run ./cmd/internal/build_libbox -target android
mkdir -p clients/android/app/libs
cp libbox.aar clients/android/app/libs/libbox.aar
```

如确实要构建 legacy flavor，还需复制 `libbox-legacy.aar`。通常使用 `other` 即可。
核心库的自动复制逻辑针对相邻 `sing-box-for-android` 目录，上述子模块布局需要显式复制。

在 Android checkout 的 `local.properties` 中配置 SDK 路径及自己的签名参数：

```properties
sdk.dir=/absolute/path/to/android-sdk
NATIVELINK_KEYSTORE=/absolute/private/path/to/nativelink-release.keystore
KEYSTORE_PASS=YOUR_PRIVATE_PASSWORD
ALIAS_NAME=YOUR_SIGNING_ALIAS
ALIAS_PASS=YOUR_PRIVATE_PASSWORD
```

APK 发布构建（普通签名包）：

```bash
cd clients/android
./gradlew :app:assembleOtherRelease -PnativeLinkApplicationId=com.nativerouting.nativelink
```

模板导出可使用 `-PnativeLinkTemplate=true`，只对 release 配置关闭签名，保留原
应用编译和优化；生成的是**未签名模板**，不能作为安装包交付。普通 release 构建
不传这个参数时仍要求自己的签名材料。一次性模板生成脚本还会核对 universal APK
与固定 marker，之后由移动打包服务在写入激活资源后完成最终签名与验签。

输出目录为 `app/build/outputs/apk/other/release/`。应用默认不使用上游的 release.keystore；
本地 `app/nativelink-release.keystore` 是未提供外部路径时的文件名，不包含任何默认私钥。

在完成构建及真机验证前，不应发布为“下载安装即用正式版”。最低实测应覆盖首次授权、
注册响应丢失重试、手动停止与重启、三种方向往返切换、坏配置回滚、断网恢复、撤销后
重新激活，以及抓包确认控制 API 没有绕回自身 TUN。

## 官方参考

- [Android VPN 生命周期及首次授权](https://developer.android.com/develop/connectivity/vpn)
- [核心 1.14.7 构建脚本](https://github.com/SagerNet/sing-box/blob/v1.14.7/cmd/internal/build_libbox/main.go)
- [核心 1.14.7 CI 工具链](https://github.com/SagerNet/sing-box/blob/v1.14.7/.github/workflows/build.yml)
- [libbox FD 所有权](https://github.com/SagerNet/sing-box/blob/v1.14.7/experimental/libbox/service.go)
- [核心重载顺序](https://github.com/SagerNet/sing-box/blob/v1.14.7/daemon/started_service.go)
- [对应 Android 项目](https://github.com/SagerNet/sing-box-for-android/tree/f8d872366f15945f2bde7ebd2f8c47079ff36494)

SFA 及核心的许可、原作者声明和对应完整源码应随定制发行保留；NativeLink 是独立定制名称。
