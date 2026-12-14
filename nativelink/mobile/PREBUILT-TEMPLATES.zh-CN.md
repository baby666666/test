# 预制基础包：一次编译，以后写入路由器地址再签名

手机安装包使用两个阶段。第一次从固定 sing-box 1.14.7 和 NativeLink 补丁编译出 Android、iOS 基础模板。以后为不同路由器或手机生成安装包，只向模板写入接入地址、单次激活信息和可选路由器 CA，再重新签名，不重新编译核心。

普通官方 sing-box 安装包没有本项目的注册、确认版本、路由器模式控制和私有 CA 处理代码，不能作为 NativeLink 模板。模板必须包含固定 `nativelink-template.json` 标记，并与外部 manifest、源代码和补丁摘要匹配。模板不包含任何路由器地址、激活信息、设备私钥或用户签名密钥。

## 路由器上的使用顺序

1. 在 NativeLink 页面填写手机可访问的 HTTPS 地址和 WireGuard 公网 IPv4，保存并启动手机接入。首次设置会在路由器本地生成私有 CA 和包含对应 IP/DNS 名称的证书。TCP 本地监听端口为 19443；有端口映射时，HTTPS 外部地址填写映射后的地址。各 WG UDP 端口也必须能到达路由器。
2. 分别配置 Android 打包服务、iOS 打包服务的 HTTPS 地址、配对令牌及必要 CA。
3. 选择 Android APK 或 iOS IPA，选择“绑定本路由器”，点击“生成绑定安装包”。由本机接入服务创建邀请，邀请通过 HTTPS 只发送给已配对的打包服务。
4. 下载签名通过的包，在手机上安装、首次打开并确认系统 VPN 授权。路由器随后创建独立接口，手机领取配置并确认。用途仍可在路由器后台切换。

每份绑定包的邀请只允许一个安装实例激活，有效期 24 小时；过期后重新生成。多台手机分别生成绑定包，也可使用通用包并在首次打开时输入各自的激活文件。手机第一次注册时生成自己的身份和密钥，模板中没有共用的 WG 私钥。重复提交同一个构建请求会复用邀请，网络超时不会重新消耗一次激活。

已有接入设置只能在此首次配置界面读取和再次启动，不会因重复点击而更换 CA 或设备身份。改变已经使用的 IP/域名需要同时处理证书、旧手机配置与重新绑定。自动生成的服务器叶子证书有效期一年；续期应使用同一 CA，不能用新的 CA 静默替换已被手机信任的身份。

## 第一次构建模板

先用 `tools/prepare_mobile.py` 取得锁定提交。Android 需要固定 Go 1.26.11、OpenJDK 17、Android SDK 37.1、NDK 28.0.13004108 和联网下载依赖；iOS 需要 macOS、Xcode 27 / iOS SDK 及 Go 1.26.11。详细工具链依据见各平台构建说明。

```bash
python3 tools/prepare_mobile.py --workdir /absolute/mobile-inputs --platform both

python3 mobile/build_mobile_template.py \
  --platform android --source /absolute/NativeLink-source \
  --core /absolute/mobile-inputs/core --app /absolute/mobile-inputs/android \
  --output /absolute/NativeLink-android-build \
  --bundle-id com.yourcompany.nativelink
```

iOS 在 Mac 上使用同一入口：

```bash
python3 mobile/build_mobile_template.py \
  --platform ios --source /absolute/NativeLink-source \
  --core /absolute/mobile-inputs/core --app /absolute/mobile-inputs/ios \
  --output /absolute/NativeLink-ios-build \
  --bundle-id com.yourcompany.nativelink
```

每次使用新的输出目录。构建器从输入仓库的固定提交创建全新隔离工作树，重新应用所交付的补丁，并核对客户端递归子模块；调用者目录中的未跟踪文件、忽略文件和其他修改不会成为构建输入。它不修改系统 Go，iOS 的 Go 修正只作用于输出目录中的独立工具链副本。

### 首次模板复用官方核心

本项目只修改客户端，核心保持上方固定提交，因此首次模板也可以复用该提交的官方
Actions 核心产物。把对应平台的 ZIP 放进独立输入目录，在上述构建命令增加
`--prebuilt-core-dir /absolute/official-core-inputs`。该目录必须与源码和输出目录互不嵌套。

| 平台 | 官方工作流 | 固定输入 |
| --- | --- | --- |
| Android | [run 46639322254](https://github.com/SagerNet/sing-box/actions/runs/46639322254) | `libbox-android-arm.zip`、`libbox-android-arm64.zip`、`libbox-android-386.zip`、`libbox-android-amd64.zip` |
| iOS | [run 46614806242](https://github.com/SagerNet/sing-box/actions/runs/46614806242) | `libbox-apple-ios-arm64.zip` |

各 ZIP 的 artifact ID、确切字节数和 SHA-256 固定在 `core_prebuilt.py`。下载后必须
保持这些原始 ZIP 字节；更换版本、重新压缩或内容损坏都会拒绝。Android 通过同一
核心提交中的官方 `cmd/internal/merge_aar` 合并四架构，并校验共享成员一致；iOS
要求唯一的 arm64 真机 framework。`TEMPLATE-BUILD.json` 的 `core_dependency`
记录本次采用源码构建还是官方预编译核心。两种路径都要实际编译定制客户端，产物
仍需经过后续签名与真机验证。

Actions 产物有保留期限，应自行保存已验证的输入；上游过期后仍可使用不带
`--prebuilt-core-dir` 的完整源码构建路径，不降低版本或跳过输入校验。

工具链预检可以单独运行：

```bash
python3 mobile/build_mobile_template.py --platform android --preflight-only
python3 mobile/build_mobile_template.py --platform ios --preflight-only
```

预检成功不等同于编译成功。真正完成编译后，才生成对应的模板、manifest 和 `TEMPLATE-BUILD.json`：

| 平台 | 模板 | 外部 manifest |
| --- | --- | --- |
| Android | NativeLink-android-template.apk | NativeLink-android-template.json |
| iOS | NativeLink-ios-template.ipa | NativeLink-ios-template.json |

**上述是未签名模板，不能作为已签名安装包分发。** 外部 manifest 绑定模板摘要、完整 NativeLink 源码树及文件权限摘要、锁文件/补丁摘要、资源路径与固定应用标识。只有在真实模板产生后才能用 `template_manifest.py` 描述它；人工生成标记或用测试 ZIP 代替编译结果不构成交付。

## 每次绑定与签名

Android 打包服务可在 Linux 上运行，固定执行模板注入、`zipalign`、`apksigner sign`、`apksigner verify`，并核对签名证书和原有资源。使用同一发布密钥，才能保持后续更新身份。

当前 iOS 实现使用 Mac 上的原生 `codesign` 完成重签与严格验证，无须每次运行 Xcode 全量编译。主 App 和 Packet Tunnel Extension 需要匹配固定 Bundle ID、App Group、共享 Keychain 和 VPN 权限的描述文件。工具从实际描述文件读取 AppIdentifierPrefix，分别签署 App 和扩展；不能将 Team ID 当作这个前缀。当前 Linux iOS 打包服务会明确报告不可用，不用通用 zsign 成功退出代替完整签名验证。

打包服务部署及本地模板绑定命令见构建服务的 `MOBILE-TEMPLATES.zh-CN.md`。签名私钥、描述文件及部署数据放在打包服务私有目录，不放进固件、源码包、模板或网页表单。

静态签名验证仍不能代替真机验收。首次授权、后台与锁屏、蜂窝/Wi-Fi 切换、三模式真实 TCP/UDP 出口、撤销和断线恢复，都要在对应手机上测试。报告应分别记录“模板编译”“安装包签名”和“真机验证”的结果。
