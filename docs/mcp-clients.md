# MCP 客户端接入配置

把 `mcp_server/mcp_cheatengine.py` 接到常见的 MCP 客户端上，配置只需要一条 stdio 启动命令。默认走 Windows 命名管道 `\\.\pipe\CE_MCP_Bridge_v99`，Cheat Engine 侧必须先加载 `mcp_server/ce_mcp_bridge.lua`。

## 准备

1. 打开 Cheat Engine 的 Lua 引擎（`Ctrl+Alt+L`），执行 `mcp_server/ce_mcp_bridge.lua`，等它打出 bridge 监听提示。
2. 装依赖：

   ```bat
   python -m pip install -r mcp_server/requirements.txt
   ```

3. 记住 `mcp_server/mcp_cheatengine.py` 的绝对路径，下面每份配置都要填。

## Claude Desktop

打开 `设置 → 开发者 → 编辑配置`（Windows 下是 `%APPDATA%\Claude\claude_desktop_config.json`），写入：

```json
{
  "mcpServers": {
    "cheatengine": {
      "command": "python",
      "args": ["C:\\path\\to\\CE-MCP-Plugin\\mcp_server\\mcp_cheatengine.py"]
    }
  }
}
```

保存后重启客户端，工具列表里出现 `cheatengine` 即可用。

## Cursor

项目级配置放 `.cursor/mcp.json`，全局配置在 `设置 → MCP → Add new MCP server` 打开的文件里，键名同样是 `mcpServers`：

```json
{
  "mcpServers": {
    "cheatengine": {
      "command": "python",
      "args": ["C:\\path\\to\\CE-MCP-Plugin\\mcp_server\\mcp_cheatengine.py"]
    }
  }
}
```

## Cline / Roo Code（VS Code）

在侧边栏的 MCP Servers → Configure MCP Servers 打开 `cline_mcp_settings.json`：

```json
{
  "mcpServers": {
    "cheatengine": {
      "command": "python",
      "args": ["C:\\path\\to\\CE-MCP-Plugin\\mcp_server\\mcp_cheatengine.py"],
      "disabled": false,
      "autoApprove": []
    }
  }
}
```

## 走 TCP relay

命名管道跨不过 WSL、容器和另一台机器，这类场景先在 Windows 侧起 relay：

```bat
python mcp_server/ce_tcp_relay.py --host 127.0.0.1 --port 9876
```

再让 MCP server 改走 TCP，加三个环境变量：

```json
{
  "mcpServers": {
    "cheatengine": {
      "command": "python",
      "args": ["C:\\path\\to\\CE-MCP-Plugin\\mcp_server\\mcp_cheatengine.py"],
      "env": {
        "CE_MCP_TRANSPORT": "tcp",
        "CE_MCP_HOST": "127.0.0.1",
        "CE_MCP_PORT": "9876"
      }
    }
  }
}
```

relay 侧的三个参数与 server 侧的环境变量一一对应：

| relay 参数 | 默认值 | server 环境变量 |
|---|---|---|
| `--host` | `127.0.0.1` | `CE_MCP_HOST` |
| `--port` | `9876` | `CE_MCP_PORT` |
| `--pipe` | `\\.\pipe\CE_MCP_Bridge_v99` | 无（server 固定连这个管道名） |

## 常见问题

- **客户端报连不上管道**：先在 CE 里确认 bridge 已加载；仍然失败就改用上面的 TCP relay。
- **端口被占用**：`--port` 和 `CE_MCP_PORT` 改成同一个空闲端口，两处不一致会一直连不上。
- **提示找不到 `python`**：把配置里的 `command` 换成解释器绝对路径（`where python` 查），客户端进程的 PATH 不一定和终端一样。
- **工具列表是空的**：说明 stdio 进程启动就退出了，先用同一条命令在终端里直接跑一次看报错。
