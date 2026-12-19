# client-cli-rs

<!-- languages:begin -->
[English](README.md) · [Русский](README.ru.md) · **中文** · [Español](README.es.md)
<!-- languages:end -->
<!-- translation of README.md: 4d699c63e473 -->

[Keycloak](https://www.keycloak.org) 26.5.3 命令行客户端的 Rust 移植版：`kcadm`（管理 CLI）和 `kcreg`（客户端注册 CLI），移植自上游的
[`integration/client-cli`](https://github.com/keycloak/keycloak/tree/26.5.3/integration/client-cli)。它们无需 JVM 即可运行，
行为与原版一致：相同的命令、选项、输出、退出码和 `kcadm.config` 文件。

本项目是 [keycloak-rs](https://github.com/oxidestack/keycloak-rs)（Keycloak 的 Rust 重新实现）的一部分，后者的镜像用这些工具取代 Java 版本。

**状态：kcadm 和 kcreg 均已移植。** 库中包含两个工具共用的部分：配置文件（按 Java 工具写出的格式逐字节读写）、`--fields`
与 CSV/JSON 输出、`-s`/`-d` 属性操作，以及为它们移植的上游单元测试；HTTP 客户端（truststore、`--insecure`、上游的错误文本）
和认证（密码、客户端密钥和签名 JWT 登录，令牌刷新），均已与参照 kcadm 的配置文件和消息核对。`kcadm`
已能像原版一样解析整个命令行（所有选项、`--help` 文本、错误消息和退出码），并能执行 `help`、`config credentials` /
`config truststore` 在内的所有命令，包括资源命令（`create`、`get`、`update`、`delete`、`get-roles`、`add-roles`、
`remove-roles`、`set-password`、`new-object`），其输出、退出码和请求均已在同一服务器上与参照 kcadm 核对。`kcreg` 以同样方式解析整个命令行，并执行 `help`、`config` 命令
（`credentials`、`truststore`、`initial-token`、`registration-token`）、`attrs` 以及各项操作（`create`、`get`、`update`、
`delete`、`update-token`），其输出、退出码和请求均已在同一服务器上与参照 kcreg 核对。

## 目录结构

- `upstream/`：Keycloak 26.5.3 标签，只读子模块（`git submodule update --init --depth 1`）。
- `src/bin/kcadm.rs`、`src/bin/kcreg.rs`：两个二进制文件；`src/lib.rs`：共享库。
- `tests/`：测试。上游针对这些工具的测试会随移植进度在 CI 中对移植版运行，通过与失败的数量打印在作业日志中。

## 构建与测试

```sh
git clone --recursive https://github.com/oxidestack/client-cli-rs.git
cargo test
```

## 贡献、安全、治理

[CONTRIBUTING.md](CONTRIBUTING.md)、[SECURITY.md](SECURITY.md)、[GOVERNANCE.md](GOVERNANCE.md)、
[MAINTAINERS.md](MAINTAINERS.md)、[ROADMAP.md](ROADMAP.md)、[ADOPTERS.md](ADOPTERS.md)。所有参与者须遵守
[行为准则](CODE_OF_CONDUCT.md)。

## 获取帮助

请询问 [DeepWiki](https://deepwiki.com/oxidestack/client-cli-rs)（根据代码作答；两者不一致时以文档为准），或发起
[GitHub Discussion](https://github.com/oxidestack/client-cli-rs/discussions)。

## 许可证

代码：[Apache-2.0](LICENSE)。文档：[CC-BY-4.0](https://creativecommons.org/licenses/by/4.0/)。取自 Keycloak 的材料保留其 Apache-2.0 许可证（[NOTICE](NOTICE)）。
