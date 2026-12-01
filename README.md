# secret-teeproxy-ta

本分支同步模型提供商密钥保护 TA 的 TIPC 实现。TA 通过
`com.kylinos.systemai.model_provider` 命名端口接收灵润进程内 CA 的连接，
在每条连接的加密通道上交换 LSP/1。模型 Key 由 TA 内的 GP 私有对象保存，
上游鉴权和 TLS 也由 TA 处理。

TA 源码与 [xtee-apps 产品提交 f963701](https://gitee.com/jose47/xtee-apps/commit/f963701c19b7d647628a81103dd241bfd3e93034)
对应。LSP 协议和加密 TIPC 传输依赖固定到 xtee-apps 的 `169cdab` 提交。
TA UUID 继续使用 `c86d23b9-e568-509e-a9b2-0ad40668caf5`，
凭据库格式和既有数据卷沿用原实现。

## 测试与构建

宿主回归包含 GP 存储模拟和 TIPC 入口测试。使用 Rust nightly
`nightly-2026-08-04`。定向的 `allocator_api` 编译选项用于发布版
`tipc-std 0.3.1`，Cargo 的构建目录兼容选项用于
`mbedtls-smx 0.13.11`。

```sh
host=$(rustc -vV | sed -n 's/^host: //p')
cargo +nightly-2026-08-04 -Z profile-rustflags \
    --config unstable.build-dir-new-layout=false \
    --config 'profile.dev.package.tipc-std.rustflags=["-Zcrate-attr=feature(allocator_api)"]' \
    test --locked --features tee --target "$host"
```

构建 ARM64 TA 需要为该 nightly 安装 `aarch64-unknown-linux-musl`
目标，并配置对应的 musl C/C++ 工具链和 Cargo 链接器。

```sh
cargo +nightly-2026-08-04 -Z profile-rustflags \
    --config unstable.build-dir-new-layout=false \
    --config 'profile.release.package.tipc-std.rustflags=["-Zcrate-attr=feature(allocator_api)"]' \
    build --locked --release --features tee --bin secret-teeproxy-ta \
    --target aarch64-unknown-linux-musl
```

## 产品部署

[产品 TIPC 分支](https://gitee.com/jose47/xtee-apps/tree/feat/model-provider-key-protection-tipc)
负责生成签名 TA、启动脚本和可信侧根盘。使用该分支的
`gp/Makefile` 中的 `model-provider-bundle` 和 `gp/scripts/deploy-model-provider.py`
生成配对产物。启动脚本先校验已初始化的凭据库，或处理完成检查的新空卷，
然后在可信侧以 `--serve-tipc` 启动签名 TA。

`docs/` 和 `tools/teec-probe/` 保留早期 GP 路径的合同和测试记录。
当前 TIPC 的构建入口在仓库根目录。
