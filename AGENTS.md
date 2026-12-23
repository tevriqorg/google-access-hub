<!-- PC-C-GOVERNANCE-HEADER:START -->
> **C 仓库全局治理继承**（开工前 fresh-read `tevriqorg/context` 当前 `main`）
> 必读：[`governance/AI_MISTAKES.md`](https://github.com/tevriqorg/context/blob/main/governance/AI_MISTAKES.md) · [`AGENTS.md`](https://github.com/tevriqorg/context/blob/main/AGENTS.md)
> 全局红线：默认简体中文（代码/标识保留英文）｜禁密钥/签名/真实姓名/私人邮箱/内网原始数据入 Git｜GitHub 面向人记录附 `By <AgentName>`（禁入正文末尾）｜短期分支合并后删除｜`mac-mini-m6` 下载/构建遵守「P1 `BACKGROUND` 优先 → 国内镜像 → >100 MB 须本人批准」。
<!-- PC-C-GOVERNANCE-HEADER:END -->

# AGENTS.md

## Authority

Before changing Google Access Hub, fresh-read `tevriqorg/infra#46`. It is the requirement and implementation authority. Chat history and old comments do not override it.

## Security rules

- Never commit Google client secrets, refresh tokens, service credentials, master keys, real account data, or production audit payloads.
- Refresh tokens belong only to Google Access Hub. Downstream services must never receive them.
- Request Google scopes incrementally and only for a real implemented consumer.
- Do not add an arbitrary URL proxy. Google upstream hosts, methods, and paths must be explicitly modeled.
- Real Google OAuth/API access is blocked until `tevriqorg/infra#46` reaches G4.
- Mail Hub Gmail Census/backfill remains separately governed by `tevriqorg/infra#39`.

## Build and deployment governance

This is a public repository. All release compilation and tests run in GitHub Actions. Runtime hosts only download, verify, and deploy Actions artifacts. Do not run release `go build`, `go test`, or equivalent production build commands on Vela.

Every deployable artifact must include commit/run provenance and SHA256 verification.
