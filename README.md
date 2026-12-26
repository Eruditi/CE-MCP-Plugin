# CE-MCP-Plugin

[English](README_EN.md) | 中文

Cheat Engine MCP (Memory Cheat Plugin) - AI Integration Plugin for Cheat Engine

## 项目简介

CE-MCP-Plugin是一个为Cheat Engine开发的AI集成插件，允许Cheat Engine与外部AI工具建立稳定连接，接收并执行AI发送的指令。该插件为Cheat Engine提供了AI驱动的内存修改和游戏作弊功能。


> 💡 **如果这个插件帮到了你**——给仓库点个 **⭐ Star**，并 [关注作者 @Eruditi](https://github.com/Eruditi)：
> MCP 工具生态持续更新中，新版本与新项目发布第一时间可见。
## 两种实现

本仓库提供两种 CE 的 MCP 接入方式，按需选择：

| | C 插件（本目录根） | Python Server（`mcp_server/`） |
| --- | --- | --- |
| 形态 | CE 原生 C 插件，进程内运行 | FastMCP server + CE 内 Lua bridge |
| 通信 | 自定义 TCP / 文本协议 | MCP stdio ↔ 命名管道（或 TCP relay）↔ Lua |
| 默认端口 | `8888`（连 AI 服务器，`aiServerPort`） | `9876`（`ce_tcp_relay.py` 的 `DEFAULT_PORT`） |
| 指令/工具数 | 77 命令 | **175 tools** |
| 内存扫描（scan） | ❌ 无 | ✅ `scan_all` / `next_scan` / `get_scan_results` |
| AOB / 特征码扫描 | ❌ 无 | ✅ `aob_scan` / `aob_scan_unique` / `aob_scan_module` |
| 持久扫描 / 指针扫描 | ❌ 无 | ✅ `persistent_scan_*` / `pointer_rescan` |
| 结构剖析 / 深度调试 | 基础 | ✅ `dissect_structure` / 硬件断点 / DBVM watch |

- **要 AI 驱动的"按数值找地址"（scan）** → 用 `mcp_server/` 的 Python 版，scan 是 CE Lua 引擎原生能力，开箱即用。
- **要轻量进程内接入、自定义协议** → 用根目录的 C 插件。

## 能力亮点

- **双实现**：C 原生进程内插件（77 命令，轻量）与 Python FastMCP Server（175 tools，功能完整）按需选型或并用
- **扫描全链路**：`scan_all` / `next_scan` 内存扫描、AOB 特征码扫描、持久扫描（persistent scan）、指针重扫描（pointer rescan）
- **深度调试**：结构剖析（`dissect_structure`）、硬件断点、DBVM watch
- **接入灵活**：MCP stdio ↔ 命名管道 / TCP relay，适配 Claude Desktop、Cursor 等主流 MCP 客户端

Python 版快速开始：

```bash
cd mcp_server
pip install -r requirements.txt        # mcp + pywin32
# 1) 在 Cheat Engine 里加载 ce_mcp_bridge.lua 并启动 bridge
# 2) 运行 MCP server（stdio）
python mcp_cheatengine.py
```

跨主机 / WSL / 容器场景用 `ce_tcp_relay.py` 把命名管道转成 TCP。relay 默认绑定回环地址（`127.0.0.1` / `::1` 双栈，IPv6 回环 `::1` 可用），只监听本机，不对外暴露。

relay 依赖单独装：`pip install -r requirements-tcp.txt`（pywin32）。

## 功能特性

### AI连接功能
- 与AI服务器建立TCP连接
- 支持接收和解析AI指令
- 支持通过Lua脚本向AI发送命令
- 异步通信设计，不阻塞Cheat Engine主界面

### 指令支持

本插件支持**77个命令**，涵盖以下功能类别：

#### 基础功能
- **SHOW_MESSAGE**: 显示消息框
- **PAUSE_PROCESS**: 暂停目标进程
- **UNPAUSE_PROCESS**: 恢复目标进程
- **CLOSE_CE**: 关闭 Cheat Engine

#### 内存操作
- **READ_MEMORY**: 读取内存，格式：`READ_MEMORY:address,type`
- **WRITE_MEMORY**: 写入内存，格式：`WRITE_MEMORY:address,value,type`
- **FREEZE_MEMORY**: 冻结内存，格式：`FREEZE_MEMORY:address,size`
- **UNFREEZE_MEMORY**: 解冻内存，格式：`UNFREEZE_MEMORY:freeze_id`
- **FIX_MEMORY**: 修复内存，格式：`FIX_MEMORY`

#### 汇编与反汇编
- **AUTO_ASSEMBLE**: 执行自动汇编脚本
- **ASSEMBLE**: 汇编指令，格式：`ASSEMBLE:address,instruction`
- **DISASSEMBLE**: 反汇编指令，格式：`DISASSEMBLE:address`
- **DISASSEMBLE_EX**: 增强反汇编指令，提供更详细的指令信息，格式：`DISASSEMBLE_EX:address`

#### 寄存器操作
- **CHANGE_REGISTER**: 修改寄存器，格式：`CHANGE_REGISTER:address,register_name,value`

#### DLL注入
- **INJECT_DLL**: 注入DLL，格式：`INJECT_DLL:dll_path,optional_function_name`

#### 进程管理
- **PROCESS_LIST**: 获取进程列表，格式：`PROCESS_LIST`
- **GET_PROCESS_ID**: 根据进程名获取进程ID，格式：`GET_PROCESS_ID:process_name`
- **OPEN_PROCESS**: 打开进程，格式：`OPEN_PROCESS:process_id`

#### 变速齿轮
- **SPEEDHACK**: 设置游戏速度，格式：`SPEEDHACK:speed_value`

#### 高级功能
- **GET_ADDRESS_FROM_POINTER**: 通过基址和多级偏移获取最终地址，格式：`GET_ADDRESS_FROM_POINTER:base_address,offset_count,offset1,offset2,...`
- **ADDRESS_TO_NAME**: 将地址转换为符号名称，格式：`ADDRESS_TO_NAME:address`
- **NAME_TO_ADDRESS**: 将符号名称转换为地址，格式：`NAME_TO_ADDRESS:name`
- **PREVIOUS_OPCODE**: 获取指定地址的前一条指令，格式：`PREVIOUS_OPCODE:address`
- **NEXT_OPCODE**: 获取指定地址的下一条指令，格式：`NEXT_OPCODE:address`
- **SET_BREAKPOINT**: 设置断点，格式：`SET_BREAKPOINT:address,size,trigger`
- **REMOVE_BREAKPOINT**: 移除断点，格式：`REMOVE_BREAKPOINT:address`
- **CONTINUE_FROM_BREAKPOINT**: 从断点继续执行，格式：`CONTINUE_FROM_BREAKPOINT:continue_option`

#### 内存表管理（18个命令）
- **CREATE_TABLE_ENTRY**: 创建新的内存表条目，格式：`CREATE_TABLE_ENTRY`
- **GET_TABLE_ENTRY**: 按描述获取内存表条目，格式：`GET_TABLE_ENTRY:description`
- **MEMREC_SETDESCRIPTION**: 设置条目描述，格式：`MEMREC_SETDESCRIPTION:memrec_pointer,description`
- **MEMREC_GETDESCRIPTION**: 获取条目描述，格式：`MEMREC_GETDESCRIPTION:memrec_pointer`
- **MEMREC_SETADDRESS**: 设置条目地址，格式：`MEMREC_SETADDRESS:memrec_pointer,address,offset_count,offset1,...`
- **MEMREC_GETADDRESS**: 获取条目地址，格式：`MEMREC_GETADDRESS:memrec_pointer`
- **MEMREC_SETTYPE**: 设置条目类型，格式：`MEMREC_SETTYPE:memrec_pointer,vtype`
- **MEMREC_GETTYPE**: 获取条目类型，格式：`MEMREC_GETTYPE:memrec_pointer`
- **MEMREC_SETVALUE**: 设置条目值，格式：`MEMREC_SETVALUE:memrec_pointer,value`
- **MEMREC_GETVALUE**: 获取条目值，格式：`MEMREC_GETVALUE:memrec_pointer`
- **MEMREC_SETSCRIPT**: 设置条目脚本，格式：`MEMREC_SETSCRIPT:memrec_pointer,script`
- **MEMREC_GETSCRIPT**: 获取条目脚本，格式：`MEMREC_GETSCRIPT:memrec_pointer`
- **MEMREC_SETCOLOR**: 设置条目颜色，格式：`MEMREC_SETCOLOR:memrec_pointer,color`
- **MEMREC_FREEZE**: 冻结条目，格式：`MEMREC_FREEZE:memrec_pointer,direction`
- **MEMREC_UNFREEZE**: 解冻条目，格式：`MEMREC_UNFREEZE:memrec_pointer`
- **MEMREC_ISFROZEN**: 检查条目是否冻结，格式：`MEMREC_ISFROZEN:memrec_pointer`
- **MEMREC_APPENDTOENTRY**: 追加到条目
- **MEMREC_DELETE**: 删除条目

#### 窗口管理（8个命令）
- **GET_MAIN_WINDOW_HANDLE**: 获取主窗口句柄
- **HIDE_ALL_CE_WINDOWS**: 隐藏所有CE窗口
- **UNHIDE_MAIN_CE_WINDOW**: 显示主CE窗口
- **MESSAGE_DIALOG**: 显示消息对话框
- **CREATE_FORM**: 创建表单
- **FORM_CENTER_SCREEN**: 表单居中
- **FORM_HIDE**: 隐藏表单
- **FORM_SHOW**: 显示表单

#### UI控件管理（19个命令）
- **CREATE_PANEL**: 创建面板
- **CREATE_BUTTON**: 创建按钮
- **CREATE_LABEL**: 创建标签
- **CREATE_EDIT**: 创建编辑框
- **CREATE_IMAGE**: 创建图像控件
- **IMAGE_LOAD_IMAGE_FROM_FILE**: 从文件加载图像
- **IMAGE_TRANSPARENT**: 设置图像透明度
- **IMAGE_STRETCH**: 拉伸图像
- **SET_CAPTION**: 设置控件标题
- **GET_CAPTION**: 获取控件标题
- **SET_POSITION**: 设置控件位置
- **GET_POSITION**: 获取控件位置
- **SET_SIZE**: 设置控件大小
- **GET_SIZE**: 获取控件大小
- **DESTROY_OBJECT**: 销毁对象
- **CREATE_TIMER**: 创建定时器
- **TIMER_SET_INTERVAL**: 设置定时器间隔
- **CREATE_MEMO**: 创建备忘录
- **CREATE_GROUP_BOX**: 创建分组框

#### 其他功能
- **LOAD_MODULE**: 加载模块
- **GENERATE_API_HOOK_SCRIPT**: 生成API Hook脚本
- **DEBUG_PROCESS**: 调试进程
- **AA_ADD_COMMAND**: 添加AutoAssembler命令
- **AA_DEL_COMMAND**: 删除AutoAssembler命令

### Cheat Engine集成
- 注册主菜单插件，快捷键Ctrl+A
- 提供Lua API，支持CE脚本调用
- 动态加载和卸载支持
- 完整的CE SDK集成

## 技术栈

- 语言: C
- 开发环境: Visual Studio 2019+
- 依赖: Windows SDK, Winsock2
- Cheat Engine SDK版本: 6

## 安装方法

1. 编译插件：
   - 使用Visual Studio打开`CE-MCP-Plugin.sln`
   - 选择Release配置和Win32平台
   - 编译生成`CE-MCP-Plugin.dll`

2. 安装插件：
   - 将编译好的`CE-MCP-Plugin.dll`复制到Cheat Engine的`plugins`目录
   - 启动Cheat Engine
   - 在Cheat Engine主菜单中找到"CE-MCP-Plugin"选项

## 使用说明

> 走 MCP（stdio 或 TCP relay）接 Claude Desktop、Cursor、Cline 等客户端，配置见 [docs/mcp-clients.md](docs/mcp-clients.md)。

### 1. 配置AI服务器

插件默认连接到`127.0.0.1:8888`地址。要修改AI服务器地址，请修改源代码中的以下变量：

```c
char aiServerIP[16] = "127.0.0.1"; // AI服务器IP
int aiServerPort = 8888; // AI服务器端口
```

### 2. 启动插件

1. 启动Cheat Engine
2. 插件会自动加载并尝试连接到AI服务器
3. 成功连接后会显示"Connected to AI server"消息
4. 在Cheat Engine主菜单中可以找到"CE-MCP-Plugin"选项

### 3. AI命令格式

AI服务器可以向插件发送以下格式的命令：

```
COMMAND:parameters
```

例如：
```
SHOW_MESSAGE:Hello from AI
SPEEDHACK:2.0
AUTO_ASSEMBLE:[ENABLE]\nalloc(newmem,2048)\nnewmem:\n  mov eax,100\n  ret\n[DISABLE]\n  dealloc(newmem)
```

### 4. 使用Lua API

插件提供了`aiSendCommand` Lua函数，可以在CE脚本中调用：

```lua
-- 向AI发送命令
local result = aiSendCommand("GET_HEALTH:player1")
print(result)
```

## 开发说明

### 项目结构

```
CE-MCP-Plugin/
├── CE-MCP-Plugin.c          # 主源代码文件（1684行，77个命令）
├── CE-MCP-Plugin.def        # DLL导出函数定义
├── CE-MCP-Plugin.sln        # Visual Studio解决方案
├── CE-MCP-Plugin.vcxproj    # Visual Studio项目文件
├── .github/
│   ├── workflows/
│   │   ├── dependabot-review.yml # Dependabot PR 自动评审
│   │   ├── issue-triage.yml  # Issue 自动分类与回复
│   │   ├── msbuild.yml       # C 插件编译与产物上传
│   │   ├── pr-agent.yml      # PR 自动评审
│   │   └── python-check.yml  # Python 语法与 lint
│   ├── scripts/
│   │   ├── issue_triage.py   # Issue 分类与初步回复脚本
│   │   └── pr_metadata.py    # PR 元数据对账脚本（标签/受理人/关联议题）
│   ├── ISSUE_TEMPLATE/
│   │   └── bug_report.yml    # Bug 报告模板
│   ├── dependabot.yml        # 依赖更新配置
│   └── pull_request_template.md # PR 模板
├── .coderabbit.yaml         # CodeRabbit 自动评审配置
├── .gitignore               # Git 忽略规则
├── mcp.json                 # MCP 插件清单（名称、版本、连接端口）
├── CODE_OF_CONDUCT.md       # 行为准则
├── SECURITY.md              # 安全策略与漏洞上报
├── LICENSE                  # MIT 许可证
├── bla.cpp                  # 示例辅助文件
├── bla.h                    # 示例头文件
├── cepluginsdk.h            # Cheat Engine SDK头文件
├── lua.h                    # Lua 5.3.6 头文件（与 CI 链接的静态库同版本）
├── lualib.h                 # Lua标准库头文件
├── lauxlib.h                # Lua辅助库头文件
├── luaconf.h                # Lua配置头文件
├── example-c.vcproj         # 示例项目文件
├── example-c.vcxproj.filters # 示例项目过滤器
├── mcp_server/              # Python MCP Server（完整版，175 tools，含 scan）
│   ├── mcp_cheatengine.py   # FastMCP server 主程序
│   ├── ce_mcp_bridge.lua    # CE 内 Lua bridge（命名管道）
│   ├── ce_tcp_relay.py      # 命名管道转 TCP 中继（跨主机/WSL）
│   ├── requirements.txt     # Python 依赖（mcp + pywin32）
│   ├── requirements-tcp.txt # TCP relay 依赖
│   ├── test_mcp.py          # MCP server 测试
│   ├── test_manifest.py     # 工具清单测试
│   ├── test_relay.py        # TCP relay 测试
│   └── test_pointer_parse.lua # 指针解析测试
├── docs/
│   ├── mcp-clients.md       # MCP 客户端接入配置（Claude Desktop / Cursor / Cline）
│   └── cases/               # 实战案例模板与征集说明
│       └── README.md        # 案例征集说明与提交格式
├── tests/
│   ├── test_issue_triage.py # Issue 自动分类测试
│   └── test_pr_linking.py   # PR 关联议题解析规则测试
├── CONTRIBUTING.md          # 贡献指南
├── README_EN.md             # 英文文档
└── README.md                # 项目文档
```

### 编译选项

- 支持Win32和x64平台
- 支持Debug和Release配置
- 依赖Cheat Engine SDK头文件

### 扩展开发

要添加新的AI指令支持，请修改`ExecuteAICommand`函数：

```c
void ExecuteAICommand(AICommand* cmd) {
    if (strcmp(cmd->command, "NEW_COMMAND") == 0) {
        // 实现新指令逻辑
    }
    // 其他指令...
}
```

## 注意事项

1. 确保AI服务器正在指定端口运行
2. 插件仅支持Windows平台
3. 需要Cheat Engine 7.0或更高版本
4. 建议在测试环境中使用，避免在在线游戏中使用
5. 使用时请遵守相关法律法规

## 参与贡献

欢迎 PR！从翻译文档、补客户端接入示例，到修 bug、加功能都可以。

- 提 PR 前先看 [CONTRIBUTING.md](CONTRIBUTING.md)：两种实现各自的开发环境、提交前自检清单
- 适合上手的任务在 [good first issue](https://github.com/Eruditi/CE-MCP-Plugin/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) 清单里
- PR 会自动跑一次评审（本仓 Actions 里的 PR-Agent），意见只作参考，不阻塞合并
- 报 bug 请开 Issue，附上 CE 版本、操作系统、用的哪种实现、复现步骤和报错原文

## 许可证

本项目采用MIT许可证，详见LICENSE文件。

## 更新日志

### v1.1 (2026-12-04)
- 新增 Python MCP Server 完整版（`mcp_server/`），提供 175 个 tools
- 内置完整内存扫描：`scan_all` / `next_scan` / `get_scan_results`
- 支持 AOB 特征码扫描、持久扫描、指针重扫描
- 支持结构剖析与深度调试（硬件断点、DBVM watch）
- README 新增「两种实现」对比章节，说明 C 插件与 Python 版的定位与选型
- 同步命令清单至实际代码（77 个命令，修正重构后的命令名与格式）

### v1.0 (2026-01-04)
- 初始版本发布
- 实现AI连接功能
- 支持多种CE操作指令
- 提供Lua API

## 联系方式

如有问题或建议，请通过以下方式联系：

- 提交GitHub Issue
- 发送邮件至：[evildoerhacker@gmail.com]
---

**免责声明**：本插件仅用于学习和研究目的，请勿用于非法用途。使用本插件造成的任何后果，由使用者自行承担。