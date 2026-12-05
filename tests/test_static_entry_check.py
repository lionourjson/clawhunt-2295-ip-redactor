"""验收标准 4：AST 静态检查脚本确认模块内只有统一入口调用模型网关，并拦截绕过反例。"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from scripts.check_llm_entry import main as check_main
from scripts.check_llm_entry import scan_directory

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_acceptance_4_static_check_passes_on_real_module() -> None:
    """验收标准 4：真实 app/ip 源码通过 AST 静态检查（退出码 0，0 违规）。"""
    target = REPO_ROOT / "app" / "ip"
    scanned, violations = scan_directory(target)
    assert scanned >= 6
    assert violations == []

    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "check_llm_entry.py"), str(target)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "STATIC CHECK PASSED" in proc.stdout


def test_static_check_rejects_bypass_counterexamples(tmp_path: Path) -> None:
    """反例验证：直导、别名导入、函数体内局部导入、importlib 动态导入绕过均被拦截并退出非零。"""
    bypass_cases = {
        "direct_import.py": (
            "from app.ip.gateway_stub import call_raw_llm_gateway\n"
            "def bad(x):\n"
            "    return call_raw_llm_gateway(x)\n"
        ),
        "alias_import.py": (
            "import app.ip.gateway_stub as gw\n"
            "def bad(x):\n"
            "    return gw.LowLevelLlmGatewayClient().complete(x)\n"
        ),
        "local_import.py": (
            "def bad(x):\n"
            "    from .gateway_stub import LowLevelLlmGatewayClient as Client\n"
            "    return Client().complete(x)\n"
        ),
        "dynamic_import.py": (
            "import importlib\n"
            "def bad(x):\n"
            "    mod = importlib.import_module('app.ip.gateway_stub')\n"
            "    return mod.call_raw_llm_gateway(x)\n"
        ),
    }

    for fname, code in bypass_cases.items():
        case_dir = tmp_path / fname.replace(".py", "")
        case_dir.mkdir()
        (case_dir / fname).write_text(code, encoding="utf-8")
        exit_code = check_main([str(case_dir)])
        assert exit_code != 0, f"绕过反例 {fname} 未被静态检查拦截"
