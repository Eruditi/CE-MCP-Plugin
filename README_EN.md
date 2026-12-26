# CE-MCP-Plugin

MCP (Memory Cheat Plugin) for Cheat Engine — an AI integration plugin for Cheat Engine.

> 💡 **If this plugin is useful to you** — star the repo and [follow @Eruditi](https://github.com/Eruditi).
> The MCP tooling keeps growing; new versions and projects show up there first.

## Overview

CE-MCP-Plugin connects Cheat Engine to an external AI client, receives the commands it sends, and executes them inside CE. In practice that means AI-driven memory editing and game cheating workflows driven from an MCP client.

## Two implementations

The repo ships two ways to talk to CE over MCP. Pick whichever fits:

| | C plugin (repo root) | Python server (`mcp_server/`) |
| --- | --- | --- |
| Form | Native C plugin, runs in-process | FastMCP server + Lua bridge inside CE |
| Transport | Custom TCP / text protocol | MCP stdio ↔ named pipe (or TCP relay) ↔ Lua |
| Commands / tools | 77 commands | **175 tools** |
| Memory scan | ❌ none | ✅ `scan_all` / `next_scan` / `get_scan_results` |
| AOB / signature scan | ❌ none | ✅ `aob_scan` / `aob_scan_unique` / `aob_scan_module` |
| Persistent / pointer scan | ❌ none | ✅ `persistent_scan_*` / `pointer_rescan` |
| Structure dissect / deep debug | basic | ✅ `dissect_structure` / hardware breakpoints / DBVM watch |

- **Want "find the address by value" driven by AI (scan)?** Use the Python server in `mcp_server/`. Scanning is a native CE Lua capability, so it works out of the box.
- **Want a lightweight in-process plugin with your own protocol?** Use the C plugin at the repo root.

## Highlights

- **Two implementations**: native in-process C plugin (77 commands, lightweight) and a Python FastMCP server (175 tools, full feature set). Use either, or both.
- **Full scan pipeline**: `scan_all` / `next_scan` memory scans, AOB signature scans, persistent scans, pointer rescans.
- **Deep debugging**: structure dissection (`dissect_structure`), hardware breakpoints, DBVM watch.
- **Flexible transport**: MCP stdio ↔ named pipe or TCP relay, so mainstream MCP clients such as Claude Desktop and Cursor can connect.

Quick start for the Python server:

```bash
cd mcp_server
pip install -r requirements.txt        # mcp + pywin32
# 1) load ce_mcp_bridge.lua in Cheat Engine and start the bridge
# 2) run the MCP server over stdio
python mcp_cheatengine.py
```

For cross-host, WSL or container setups, `ce_tcp_relay.py` turns the named pipe into TCP.

## Features

### AI connection

- Opens a TCP connection to the AI server
- Receives and parses AI commands
- Sends commands back to the AI from Lua scripts
- Async by design, so the CE main window stays responsive

### Commands

The plugin implements **77 commands**. See the Chinese [README.md](README.md#指令支持) for the full list grouped by category; the table below is the summary.

### Cheat Engine integration

- Registers a main-menu plugin entry, hotkey `Ctrl+A`
- Exposes a Lua API callable from CE scripts
- Loads and unloads dynamically
- Built against the CE SDK

## Tech stack

- Language: C
- Toolchain: Visual Studio 2019+
- Dependencies: Windows SDK, Winsock2
- Cheat Engine SDK: version 6

## Build and install

1. Build the plugin
   - Open `CE-MCP-Plugin.sln` in Visual Studio
   - Select the Release configuration and the Win32 platform
   - Build to produce `CE-MCP-Plugin.dll`

2. Install it
   - Copy `CE-MCP-Plugin.dll` into Cheat Engine's `plugins` directory
   - Start Cheat Engine
   - The "CE-MCP-Plugin" entry appears in the CE main menu

## Usage

> Connecting over MCP (stdio or TCP relay) to Claude Desktop, Cursor, Cline and other clients: see [docs/mcp-clients.md](docs/mcp-clients.md).

### 1. Point the plugin at your AI server

The plugin connects to `127.0.0.1:8888` by default. To change it, edit these two variables in the source:

```c
char aiServerIP[16] = "127.0.0.1"; // AI server IP
int aiServerPort = 8888; // AI server port
```

### 2. Start the plugin

1. Start Cheat Engine
2. The plugin loads automatically and tries to connect
3. On success it prints "Connected to AI server"
4. The "CE-MCP-Plugin" entry is available in the CE main menu

### 3. Command format

The AI server sends commands in this form:

```
COMMAND:parameters
```

For example:

```
SHOW_MESSAGE:Hello from AI
SPEEDHACK:2.0
AUTO_ASSEMBLE:[ENABLE]\nalloc(newmem,2048)\nnewmem:\n  mov eax,100\n  ret\n[DISABLE]\n  dealloc(newmem)
```

### 4. Lua API

The plugin registers `aiSendCommand`, callable from CE scripts:

```lua
-- send a command to the AI
local result = aiSendCommand("GET_HEALTH:player1")
print(result)
```

## Development

### Project layout

```
CE-MCP-Plugin/
├── CE-MCP-Plugin.c          # main source (1684 lines, 77 commands)
├── CE-MCP-Plugin.def        # DLL export definitions
├── CE-MCP-Plugin.sln        # Visual Studio solution
├── CE-MCP-Plugin.vcxproj    # Visual Studio project
├── .github/
│   ├── workflows/
│   │   ├── dependabot-review.yml # Dependabot PR review
│   │   ├── issue-triage.yml  # issue labelling and first reply
│   │   ├── msbuild.yml       # C plugin build and artifact upload
│   │   ├── pr-agent.yml      # PR review
│   │   └── python-check.yml  # Python syntax and lint
│   ├── scripts/
│   │   ├── issue_triage.py   # issue classification and reply script
│   │   └── pr_metadata.py    # PR metadata reconciliation (labels/assignee/linked issue)
│   ├── ISSUE_TEMPLATE/
│   │   └── bug_report.yml    # bug report template
│   ├── dependabot.yml        # dependency update config
│   └── pull_request_template.md # PR template
├── .coderabbit.yaml         # CodeRabbit review config
├── .gitignore               # git ignore rules
├── mcp.json                 # MCP plugin manifest (name, version, port)
├── CODE_OF_CONDUCT.md       # code of conduct
├── SECURITY.md              # security policy and vulnerability reporting
├── LICENSE                  # MIT license
├── bla.cpp                  # sample helper file
├── bla.h                    # sample header
├── cepluginsdk.h            # Cheat Engine SDK header
├── lua.h                    # Lua 5.3.6 headers (same version as the static libs CI links)
├── lualib.h
├── lauxlib.h
├── luaconf.h
├── example-c.vcproj
├── example-c.vcxproj.filters
├── mcp_server/              # Python MCP server (full version, 175 tools, scan included)
│   ├── mcp_cheatengine.py   # FastMCP server entry point
│   ├── ce_mcp_bridge.lua    # Lua bridge inside CE (named pipe)
│   ├── ce_tcp_relay.py      # named pipe → TCP relay (cross-host / WSL)
│   ├── requirements.txt     # Python deps (mcp + pywin32)
│   ├── requirements-tcp.txt # relay deps
│   ├── test_mcp.py          # MCP server tests
│   ├── test_manifest.py     # tool manifest test
│   ├── test_relay.py        # TCP relay tests
│   └── test_pointer_parse.lua # pointer parsing tests
├── docs/
│   ├── mcp-clients.md       # MCP client setup (Claude Desktop / Cursor / Cline)
│   └── cases/               # case template and call for contributions
│       └── README.md        # how to submit a case
├── tests/
│   ├── test_issue_triage.py # issue triage tests
│   └── test_pr_linking.py   # PR-to-issue linking tests
├── CONTRIBUTING.md          # contribution guide
├── README_EN.md             # English docs
└── README.md                # project docs (Chinese)
```

### Build options

- Win32 and x64 platforms
- Debug and Release configurations
- Requires the Cheat Engine SDK headers

### Adding a command

New AI commands are handled in `ExecuteAICommand`:

```c
void ExecuteAICommand(AICommand* cmd) {
    if (strcmp(cmd->command, "NEW_COMMAND") == 0) {
        // implement the command here
    }
    // other commands...
}
```

## Notes

1. The AI server has to be listening on the configured port.
2. Windows only.
3. Requires Cheat Engine 7.0 or newer.
4. Test in an offline environment; don't use this in online games.
5. Follow the laws and terms that apply to you.

## Contributing

PRs are welcome — docs translation, client setup examples, bug fixes, features. See [CONTRIBUTING.md](CONTRIBUTING.md) for the workflow; beginner-sized tasks are labelled [good first issue](https://github.com/Eruditi/CE-MCP-Plugin/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22).

## License

MIT, see [LICENSE](LICENSE).

## Changelog

### v1.1 (2026-12-04)

- Added the full Python MCP server (`mcp_server/`) with 175 tools
- Built-in memory scanning: `scan_all` / `next_scan` / `get_scan_results`
- AOB signature scans, persistent scans, pointer rescans
- Structure dissection and deep debugging (hardware breakpoints, DBVM watch)
- New "two implementations" comparison section in the docs
- Command list synced with the actual code (77 commands, post-refactor names and formats fixed)

### v1.0 (2026-01-04)

- First release
- AI connection
- Core CE operations
- Lua API

## Contact

- Open a GitHub issue
- Mail: [evildoerhacker@gmail.com]

---

**Disclaimer**: this plugin is for learning and research. Don't use it for anything illegal. You are responsible for how you use it.
