#!/usr/bin/env python3
"""
v2rayN guiNDB.db 节点 IP 安全精确替换工具（replace_ip.py）
特性：
  - 严格参数化 SQL 精确匹配（绝不使用 LIKE/REPLACE 子串替换误伤 1.2.3.45 等相邻 IP）
  - 严禁 UTF-8 二进制文本替换，确保 SQLite B-Tree 零损坏
  - 通过环境变量或 CLI 参数传值，杜绝 cmd/PowerShell/Python 命令注入
  - 替换前生成时间戳备份并执行 PRAGMA integrity_check，异常或校验失败自动回滚
"""
import argparse
import datetime
import ipaddress
import os
import re
import shutil
import sqlite3
import sys
from pathlib import Path

DOMAIN_RE = re.compile(
    r"^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    r"(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$"
)


def normalize_and_validate_host(raw: str, label: str) -> tuple[str, bool]:
    """校验合法 IPv4 / IPv6（可带方括号）/ 域名，返回 (规范化裸值, 是否IPv6)。"""
    val = (raw or "").strip()
    if not val:
        raise ValueError(f"{label} 不能为空")

    inner = val[1:-1] if (val.startswith("[") and val.endswith("]")) else val
    # 拒绝任何空白或注入特殊字符
    if any(ch in inner for ch in ("'", '"', ";", "`", "$", "|", "&", "\n", "\r", " ", "\t")):
        raise ValueError(f"{label} 包含非法字符: {raw!r}")

    try:
        ip_obj = ipaddress.ip_address(inner)
        return inner, (ip_obj.version == 6)
    except ValueError:
        pass

    if len(inner) <= 253 and DOMAIN_RE.match(inner):
        return inner, False

    raise ValueError(f"{label} 不是合法的 IPv4 / IPv6 / 域名: {raw!r}")


def check_integrity(db_path: Path) -> None:
    conn = sqlite3.connect(str(db_path))
    try:
        rows = conn.execute("PRAGMA integrity_check").fetchall()
        if rows != [("ok",)]:
            raise RuntimeError(f"PRAGMA integrity_check 未通过: {rows}")
    finally:
        conn.close()


def create_timestamped_backup(db_path: Path) -> Path:
    ts = datetime.datetime.now().strftime("%Y%m%d%H%M%S")
    backup = db_path.with_name(f"{db_path.name}.bak.{ts}")
    idx = 1
    while backup.exists():
        backup = db_path.with_name(f"{db_path.name}.bak.{ts}_{idx}")
        idx += 1
    shutil.copy2(db_path, backup)
    return backup


def replace_ip_in_db(db_path: Path, old_raw: str, new_raw: str) -> int:
    if not db_path.is_file():
        raise FileNotFoundError(f"未找到数据库文件: {db_path}")

    old_bare, old_is_v6 = normalize_and_validate_host(old_raw, "旧地址")
    new_bare, new_is_v6 = normalize_and_validate_host(new_raw, "新地址")

    if old_bare == new_bare:
        raise ValueError("旧地址与新地址相同，无需替换")

    # 1. 修改前检查原库完整性
    check_integrity(db_path)

    # 2. 创建时间戳备份（永不覆盖历史备份）
    backup_path = create_timestamped_backup(db_path)
    print(f"[信息] 已创建时间戳备份: {backup_path}")

    old_bracketed = f"[{old_bare}]"
    new_bracketed = f"[{new_bare}]" if new_is_v6 else new_bare

    updated = 0
    try:
        conn = sqlite3.connect(str(db_path))
        try:
            cur = conn.cursor()
            # 检查目标表存在
            tbl = cur.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='ProfileItem'"
            ).fetchone()
            if not tbl:
                raise RuntimeError("数据库中不存在 ProfileItem 表（非有效 v2rayN guiNDB.db）")

            # 单事务精确匹配替换：只更新完全等于 old_bare 或 [old_bare] 的行，且仅递增被修改行的 configVersion
            cur.execute("BEGIN IMMEDIATE")
            if old_is_v6:
                cur.execute(
                    """
                    UPDATE ProfileItem
                    SET address = CASE
                            WHEN address = ? THEN ?
                            WHEN address = ? THEN ?
                            ELSE address
                        END,
                        configVersion = configVersion + 1
                    WHERE address = ? OR address = ?
                    """,
                    (old_bare, new_bare, old_bracketed, new_bracketed, old_bare, old_bracketed),
                )
            else:
                cur.execute(
                    """
                    UPDATE ProfileItem
                    SET address = ?,
                        configVersion = configVersion + 1
                    WHERE address = ?
                    """,
                    (new_bare, old_bare),
                )
            updated = cur.rowcount
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

        # 3. 修改后执行 SQLite 完整性校验
        check_integrity(db_path)
    except Exception as exc:
        print(f"[错误] 替换或完整性校验失败，正在自动回滚至备份 {backup_path}: {exc}", file=sys.stderr)
        shutil.copy2(backup_path, db_path)
        raise

    return updated


def main() -> int:
    parser = argparse.ArgumentParser(description="v2rayN guiNDB.db 节点地址安全精确替换工具")
    parser.add_argument("--db", default=os.environ.get("NFT_DB_FILE", ""), help="guiNDB.db 路径")
    parser.add_argument("--old", default=os.environ.get("NFT_OLD_IP", ""), help="旧 IP 或域名")
    parser.add_argument("--new", default=os.environ.get("NFT_NEW_IP", ""), help="新 IP 或域名")
    args = parser.parse_args()

    try:
        db_path = Path(args.db)
        updated = replace_ip_in_db(db_path, args.old, args.new)
    except Exception as exc:
        print(f"[错误] {exc}", file=sys.stderr)
        return 1

    if updated > 0:
        print(f"[成功] 已精确替换 {updated} 个节点的地址，PRAGMA integrity_check 校验通过！")
    else:
        print(f"[提示] 数据库中未找到精确匹配 [{args.old}] 的节点记录（未修改任何行，库完整）。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
