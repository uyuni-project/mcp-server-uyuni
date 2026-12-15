#!/usr/bin/env python3
"""Script to synchronize the tool list section in README.md with the tools exposed by the MCP server.

Usage:
    uv run release/update_readme.py
    uv run release/update_readme.py --check
"""

import argparse
import asyncio
import difflib
import os
import re
import shutil
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_README_PATH = REPO_ROOT / "README.md"


def format_description(raw_desc: str | None) -> str:
    """Format and clean a tool's docstring/description to a single concise line."""
    if not raw_desc:
        return ""

    text = raw_desc.strip()

    # Strip common parameter, input, and return section headers (including indented lines)
    text = re.split(
        r"\n\s*(?:Inputs|Args|Arguments|Parameters|Returns|Note|Raises):",
        text,
        maxsplit=1,
        flags=re.IGNORECASE,
    )[0].strip()

    # Extract first paragraph
    first_para = text.split("\n\n", 1)[0].strip()

    # Collapse multiline descriptions and excess whitespace into single spaces
    desc = " ".join(first_para.split())

    # Ensure the description ends with punctuation
    if desc and not desc.endswith((".", "!", "?")):
        desc += "."

    return desc


async def fetch_tools_via_mcp(repo_root: Path) -> list[tuple[str, str]]:
    """Retrieve tool names and descriptions using the standard MCP tools/list protocol."""
    env = dict(os.environ)
    env["UYUNI_MCP_WRITE_TOOLS_ENABLED"] = "true"
    env["UYUNI_MCP_TRANSPORT"] = "stdio"
    # Supply dummy credentials to avoid startup validation failures without connecting to Uyuni
    env.setdefault("UYUNI_SERVER", "https://uyuni.example.com")
    env.setdefault("UYUNI_USER", "dummy")
    env.setdefault("UYUNI_PASS", "dummy")

    uv_path = shutil.which("uv")
    if uv_path:
        command = uv_path
        args = ["run", "mcp-server-uyuni"]
    else:
        command = shutil.which("mcp-server-uyuni") or "mcp-server-uyuni"
        args = []

    server_params = StdioServerParameters(
        command=command,
        args=args,
        env=env,
        cwd=str(repo_root),
    )

    async with stdio_client(server_params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            tools: list[tuple[str, str]] = []
            cursor = None
            while True:
                response = await session.list_tools(cursor=cursor)
                for tool in response.tools:
                    tools.append((tool.name, tool.description or ""))
                cursor = getattr(response, "nextCursor", None)
                if not cursor:
                    break
            return tools


def fetch_tools_via_fastmcp() -> list[tuple[str, str]]:
    """Fallback mechanism to inspect registered tools directly via the FastMCP instance."""
    os.environ["UYUNI_MCP_WRITE_TOOLS_ENABLED"] = "true"
    try:
        from mcp_server_uyuni.server import mcp  # type: ignore
    except ImportError:
        import server  # type: ignore
        mcp = server.mcp

    tools: list[tuple[str, str]] = []
    if hasattr(mcp, "_tool_manager"):
        for tool in mcp._tool_manager.list_tools():
            tools.append((tool.name, tool.description or ""))
    elif hasattr(mcp, "_tools"):
        for name, tool in mcp._tools.items():
            desc = getattr(tool, "description", None) or getattr(tool, "__doc__", "") or ""
            tools.append((name, desc))
    return tools


async def get_all_tools(repo_root: Path) -> list[tuple[str, str]]:
    """Obtain all tools, preferring standard MCP protocol with fallback to direct FastMCP."""
    try:
        return await fetch_tools_via_mcp(repo_root)
    except Exception as e:
        print(f"Warning: Standard MCP tools/list failed ({e}). Falling back to direct FastMCP inspection.", file=sys.stderr)
        return fetch_tools_via_fastmcp()


def generate_tool_list_markdown(tools: list[tuple[str, str]]) -> str:
    """Generate the markdown list of tools adhering to project conventions."""
    lines = []
    for name, raw_desc in tools:
        cleaned_desc = format_description(raw_desc)
        lines.append(f"* `{name}`: {cleaned_desc}")
    return "\n".join(lines)


def update_readme_content(content: str, tools: list[tuple[str, str]]) -> str:
    """Replace only the tool list section within README content."""
    pattern = re.compile(r"(^## Tool List\s*\n+)(.*?)(\n## |\Z)", flags=re.MULTILINE | re.DOTALL)
    match = pattern.search(content)
    if not match:
        raise ValueError("Could not find '## Tool List' section in the target README file.")

    new_tool_list = generate_tool_list_markdown(tools)
    return content[:match.start(2)] + new_tool_list + content[match.end(2):]


def main() -> int:
    parser = argparse.ArgumentParser(description="Synchronize the Tool List section in README.md.")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Check if README.md is up to date without writing changes. Returns 0 if current, 1 if outdated.",
    )
    parser.add_argument(
        "--readme",
        type=Path,
        default=DEFAULT_README_PATH,
        help=f"Path to README.md (defaults to {DEFAULT_README_PATH})",
    )
    args = parser.parse_args()

    if not args.readme.is_file():
        print(f"Error: README file not found at '{args.readme}'", file=sys.stderr)
        return 1

    tools = asyncio.run(get_all_tools(REPO_ROOT))
    if not tools:
        print("Error: No tools were retrieved from the server.", file=sys.stderr)
        return 1

    current_content = args.readme.read_text(encoding="utf-8")
    new_content = update_readme_content(current_content, tools)

    if current_content == new_content:
        print("README.md tool list is up to date.")
        return 0

    if args.check:
        print("README.md tool list is outdated. Run 'uv run release/update_readme.py' to update it.", file=sys.stderr)
        diff = difflib.unified_diff(
            current_content.splitlines(keepends=True),
            new_content.splitlines(keepends=True),
            fromfile=str(args.readme),
            tofile=f"{args.readme} (updated)",
        )
        sys.stderr.writelines(diff)
        return 1

    args.readme.write_text(new_content, encoding="utf-8")
    print(f"Successfully updated tool list in '{args.readme}'.")
    return 0


if __name__ == "__main__":
    sys.exit(main())