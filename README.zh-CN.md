# univeil

> **零依赖单文件 CLI：实时检测并解码藏在 `CLAUDE.md`、`AGENTS.md`、`.cursorrules`、`SKILL.md`、`mcp.json` 和源码中的隐形 Unicode 走私、BiDi 特洛伊源码与提示词注入后门。**

[English README](README.md)

## 3 秒体验

无需安装任何第三方依赖（仅需 Python 3.9+ 标准库），运行内置演示即可看到一段看似正常的 `.cursorrules` 文件里藏了什么：

```bash
python univeil.py --demo
```

核心亮点：普通扫描器只会报“第 3 行发现 80 个不可见字符”，而 `univeil` 会直接把 `U+E0000..U+E007F` Unicode 标签走私和 Variation Selector 字节走私**实时解码为可读明文**输出在终端里。

## 常用命令

```bash
# 安装为命令行工具
pip install -e .

# 扫描整个仓库
univeil .

# 仅扫描 AI 规则 / Skill / MCP 配置文件
univeil . --ai-only

# 作为 Git pre-commit 钩子，仅扫描本次 staged 新增行
univeil --staged

# 管道扫描远程 SKILL.md，安装前先验毒
curl -s https://example.com/SKILL.md | univeil --stdin --ai-rules

# 安全清洗不可见走私字符（完整保留合法 Emoji 组合、旗帜与波斯/印度语连字）
univeil . --fix

# 输出 JSON 或 GitHub Code Scanning 兼容的 SARIF 2.1.0
univeil . --format json
univeil . --format sarif > univeil.sarif
```

## 诚实边界

- `univeil` 是**确定性静态扫描器**，不调用任何 LLM，完全离线、毫秒级运行。
- 专门拦截不可见 Unicode 走私、BiDi 双向文本欺骗（CVE-2021-42574）、Markdown 隐藏 HTML 注释指令以及高置信度越权/外泄模式；**不会**拦截纯英文自然语言形式的隐晦社工提示词。

## 运行测试

```bash
python -m unittest discover -s tests -v
```

## 开源协议

[MIT](LICENSE)
