"""AST 静态检查脚本：确认个人 IP 模块内只有统一入口 llm_gateway.py 调用底层模型网关。

用法：
    python scripts/check_llm_entry.py app/ip
退出码：
    0 = 检查通过（无绕过调用）
    1 = 发现绕过统一入口直接导入或调用底层模型网关
"""

from __future__ import annotations

import ast
import sys
from dataclasses import dataclass
from pathlib import Path

# 仅允许统一入口文件与网关桩定义文件接触底层模型网关原语
ALLOWED_FILES = frozenset({"llm_gateway.py", "gateway_stub.py"})
FORBIDDEN_MODULE_PARTS = frozenset({"gateway_stub"})
FORBIDDEN_SYMBOLS = frozenset({"LowLevelLlmGatewayClient", "call_raw_llm_gateway"})
FORBIDDEN_ATTR_CALLS = frozenset({"call_raw_llm_gateway"})


@dataclass(frozen=True, slots=True)
class Violation:
    file_path: str
    lineno: int
    reason: str


def check_file(path: Path) -> list[Violation]:
    """解析单个 Python 文件 AST，检查是否存在绕过统一入口调用底层网关的行为。"""
    if path.name in ALLOWED_FILES:
        return []

    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(path))
    violations: list[Violation] = []
    forbidden_aliases: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                parts = set(alias.name.split("."))
                if parts & FORBIDDEN_MODULE_PARTS:
                    local_name = alias.asname or alias.name.split(".")[-1]
                    forbidden_aliases.add(local_name)
                    violations.append(
                        Violation(
                            str(path),
                            node.lineno,
                            f"禁止直接导入底层网关模块 '{alias.name}'（请改用 llm_gateway.invoke_llm_safe）",
                        )
                    )
        elif isinstance(node, ast.ImportFrom):
            mod_name = node.module or ""
            mod_parts = set(mod_name.split("."))
            if mod_parts & FORBIDDEN_MODULE_PARTS:
                for alias in node.names:
                    local_name = alias.asname or alias.name
                    forbidden_aliases.add(local_name)
                violations.append(
                    Violation(
                        str(path),
                        node.lineno,
                        f"禁止从底层网关模块 '{mod_name}' 直接导入（请改用 llm_gateway.invoke_llm_safe）",
                    )
                )
            else:
                for alias in node.names:
                    if alias.name in FORBIDDEN_SYMBOLS or alias.name in FORBIDDEN_MODULE_PARTS:
                        local_name = alias.asname or alias.name
                        forbidden_aliases.add(local_name)
                        violations.append(
                            Violation(
                                str(path),
                                node.lineno,
                                f"禁止导入底层网关符号 '{alias.name}'（请改用 llm_gateway.invoke_llm_safe）",
                            )
                        )
        elif isinstance(node, ast.Call):
            # 检查直接调用禁止符号或通过动态导入 importlib.import_module("...gateway_stub") 绕过
            if isinstance(node.func, ast.Name) and (
                node.func.id in FORBIDDEN_SYMBOLS or node.func.id in forbidden_aliases
            ):
                violations.append(
                    Violation(
                        str(path),
                        node.lineno,
                        f"禁止直接调用底层网关符号 '{node.func.id}'",
                    )
                )
            elif isinstance(node.func, ast.Attribute):
                if node.func.attr in FORBIDDEN_ATTR_CALLS or node.func.attr in FORBIDDEN_SYMBOLS:
                    violations.append(
                        Violation(
                            str(path),
                            node.lineno,
                            f"禁止通过属性直接调用底层网关 '{node.func.attr}'",
                        )
                    )
                elif node.func.attr == "import_module" and node.args:
                    first = node.args[0]
                    if isinstance(first, ast.Constant) and isinstance(first.value, str):
                        if any(part in first.value for part in FORBIDDEN_MODULE_PARTS):
                            violations.append(
                                Violation(
                                    str(path),
                                    node.lineno,
                                    f"禁止动态导入底层网关模块 '{first.value}'",
                                )
                            )

    return violations


def scan_directory(target_dir: Path) -> tuple[int, list[Violation]]:
    """递归扫描目录下所有 .py 文件，返回 (扫描文件数, 违规列表)。"""
    py_files = sorted(p for p in target_dir.rglob("*.py") if "__pycache__" not in p.parts)
    all_violations: list[Violation] = []
    for file_path in py_files:
        all_violations.extend(check_file(file_path))
    return len(py_files), all_violations


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    args = argv if argv is not None else sys.argv[1:]
    target = Path(args[0]) if args else Path("app/ip")
    if not target.exists():
        print(f"ERROR: 目标路径不存在: {target}")
        return 1

    scanned, violations = scan_directory(target)
    if violations:
        print(f"STATIC CHECK FAILED: scanned={scanned} files, violations={len(violations)}")
        for v in violations:
            print(f"  - {v.file_path}:{v.lineno}: {v.reason}")
        return 1

    print(
        f"STATIC CHECK PASSED: scanned={scanned} files under {target.as_posix()}, "
        "only unified entry (llm_gateway.py) accesses low-level gateway."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
