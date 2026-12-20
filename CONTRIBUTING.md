# 贡献指南

欢迎参与 CE-MCP-Plugin！修 bug、补文档、加功能，都欢迎。从小改动开始不用有压力——错字修复直接 PR，不用先开 issue。

## 两种实现的参与方式

**Python MCP Server（`mcp_server/`）**——推荐从这里入门：

- 按 `mcp_server/` 里的快速开始说明搭好环境
- 改动后在自己常用的 MCP 客户端里实测过再提 PR

**C 插件（仓库根目录）**——需要 MSVC 环境：

- 用 Visual Studio 打开 `CE-MCP-Plugin.sln`
- 缺 Lua 库时从 Cheat Engine 安装目录复制 `lua53-32.lib` / `lua53-64.lib`；也可照 CI 的做法自建（`.github/workflows/msbuild.yml` 会下载 lua-5.3.6 源码，用 `cl /MT` + `lib` 生成同名静态库）。仓库里 4 个 Lua 头文件与之一致为 5.3.6，换版本时请头文件与库一起换
- 保证编译通过，不引入新的编译警告（历史上的警告清理见 issue #1）

## 提 PR 前自检

- PR 描述说清楚改了什么、为什么
- 涉及用法的改动，README 同步更新
- 改了 `mcp_server/` 的先本地跑一遍 `python -m pytest mcp_server/test_relay.py mcp_server/test_manifest.py`
- 中文或英文均可

## PR 上的自动评审

PR 打开或更新后会自动跑一次评审，给出改动摘要和可能的 bug 提示。需要单独触发时，在 PR 里评论（这三条命令只有仓库所有者发了才会被执行）：

- `/review` —— 重新评审一次
- `/describe` —— 重新生成 PR 描述
- `/improve` —— 提改进建议

评审意见只作参考，不阻塞合并。不同意的直接回帖说明原因即可，不用为了让它通过去改代码。

## 报 bug

开 issue 时附上：CE 版本、操作系统、用的哪种实现（C 插件 / Python server）、复现步骤和报错原文。信息全的 issue 通常当天就有回应。
