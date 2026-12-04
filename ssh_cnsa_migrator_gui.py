#!/usr/bin/env python3
"""
SSH Host Key Migrator GUI (CNSA 1.0 + PQC KEX Hybrid / CNSA 2.0)
- Target 1: Remote Linux Server via SSH (Paramiko)
- Target 2: Local Windows OpenSSH Server (C:\ProgramData\ssh)
"""

import datetime
import glob
import os
import platform
import queue
import re
import shutil
import subprocess
import sys
import threading
import uuid
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, scrolledtext, ttk

try:
    import paramiko
except ImportError:
    paramiko = None

APP_TITLE = "SSH HostKey Migrator (CNSA 1.0 + PQC KEX / CNSA 2.0)"

BLOCK_START = "# BEGIN CNSA-HOSTKEY-MANAGED"
BLOCK_END = "# END CNSA-HOSTKEY-MANAGED"
MANAGED_DIRECTIVES = {
    "hostkey",
    "hostkeyalgorithms",
    "kexalgorithms",
    "ciphers",
    "macs",
}

MODE_OPTIONS = [
    ("cnsa1-pqc-hybrid", "推奨: CNSA 1.0 ホストキー (ECDSA P-384) + PQC KEX 維持 (ML-KEM)"),
    ("cnsa2", "CNSA 2.0 準拠 (ML-DSA-87 + ML-KEM-1024 / 対応 OpenSSH 必須)"),
    ("openssh-pqc", "OpenSSH 10.6+ ネイティブ PQC (mldsa44-ed25519 + ML-KEM)"),
]

# =============================================================================
# リモート Linux サーバー側でアトミックに実行するワーカースクリプト
# =============================================================================
REMOTE_LINUX_WORKER = r"""#!/usr/bin/env python3
import argparse
import datetime
import glob
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

SSH_DIR = Path("/etc/ssh")
SSHD_CONFIG = SSH_DIR / "sshd_config"
BACKUP_ROOT = Path("/var/backups/ssh-hostkey-migration")
BLOCK_START = "# BEGIN CNSA-HOSTKEY-MANAGED"
BLOCK_END = "# END CNSA-HOSTKEY-MANAGED"
MANAGED_DIRECTIVES = {"hostkey", "hostkeyalgorithms", "kexalgorithms", "ciphers", "macs"}


class MigrationError(RuntimeError):
    pass


def run_cmd(cmd, check=True):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=check)


def query_ssh(category):
    res = run_cmd(["ssh", "-Q", category], check=False)
    if res.returncode != 0:
        raise MigrationError(f"ssh -Q {category} failed: {res.stderr.strip()}")
    return [line.strip() for line in res.stdout.splitlines() if line.strip()]


def pick_first(candidates, supported):
    s = set(supported)
    for c in candidates:
        if c in s:
            return c
    return None


def resolve_profile(mode, allow_classical_kex):
    keys = query_ssh("key")
    kex_sup = query_ssh("kex")
    ciphers = query_ssh("cipher")
    macs_sup = query_ssh("mac")

    cipher = pick_first(["aes256-gcm@openssh.com"], ciphers)
    if not cipher:
        raise MigrationError("aes256-gcm@openssh.com が未対応です。")

    if mode == "cnsa1-pqc-hybrid":
        key_alg = pick_first(["ecdsa-sha2-nistp384"], keys)
        if not key_alg:
            raise MigrationError("ecdsa-sha2-nistp384 が未対応です。")
        pqc_kex = [
            "mlkem1024nistp384-sha384",
            "mlkem1024-sha384",
            "mlkem768x25519-sha256",
            "sntrup761x25519-sha512@openssh.com",
        ]
        selected_kex = [k for k in pqc_kex if k in set(kex_sup)]
        if allow_classical_kex and "ecdh-sha2-nistp384" in set(kex_sup):
            selected_kex.append("ecdh-sha2-nistp384")
        if not selected_kex:
            raise MigrationError("利用可能な PQC KEX または ecdh-sha2-nistp384 が見つかりません。")
        mac_list = [m for m in ("hmac-sha2-512-etm@openssh.com", "hmac-sha2-512") if m in set(macs_sup)]
        return {
            "mode": mode,
            "keygen_type": "ecdsa",
            "keygen_bits": "384",
            "hostkey_filename": "ssh_host_ecdsa_p384_key",
            "hostkey_alg": key_alg,
            "kex": ",".join(selected_kex),
            "cipher": cipher,
            "mac": ",".join(mac_list) if mac_list else None,
        }

    if mode == "cnsa2":
        key_alg = pick_first(["ssh-mldsa-87", "ssh-mldsa87", "ssh-mldsa87-p384", "mldsa87"], keys)
        if not key_alg:
            raise MigrationError("このサーバーの OpenSSH は ML-DSA-87 ホストキーに未対応です。")
        kex = pick_first(["mlkem1024-sha384", "mlkem1024nistp384-sha384"], kex_sup)
        if not kex:
            raise MigrationError("ML-KEM-1024 KEX が未対応です。")
        return {
            "mode": mode,
            "keygen_type": key_alg.removeprefix("ssh-"),
            "keygen_bits": None,
            "hostkey_filename": "ssh_host_mldsa87_key",
            "hostkey_alg": key_alg,
            "kex": kex,
            "cipher": cipher,
            "mac": None,
        }

    if mode == "openssh-pqc":
        key_alg = pick_first(["ssh-mldsa44-ed25519"], keys)
        if not key_alg:
            raise MigrationError("ssh-mldsa44-ed25519 は OpenSSH 10.6+ が必要です。")
        selected_kex = [
            k for k in ("mlkem1024nistp384-sha384", "mlkem1024-sha384", "mlkem768x25519-sha256")
            if k in set(kex_sup)
        ]
        if not selected_kex:
            raise MigrationError("ML-KEM KEX が未対応です。")
        return {
            "mode": mode,
            "keygen_type": "mldsa44-ed25519",
            "keygen_bits": None,
            "hostkey_filename": "ssh_host_mldsa44_ed25519_key",
            "hostkey_alg": key_alg,
            "kex": ",".join(selected_kex),
            "cipher": cipher,
            "mac": None,
        }

    raise MigrationError(f"Unknown mode: {mode}")


def create_backup():
    ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    bdir = BACKUP_ROOT / ts
    bdir.mkdir(parents=True, exist_ok=True)
    os.chmod(BACKUP_ROOT, 0o700)
    os.chmod(bdir, 0o700)
    shutil.copy2(SSHD_CONFIG, bdir / "sshd_config")
    for p_str in glob.glob(str(SSH_DIR / "ssh_host_*")):
        p = Path(p_str)
        if p.is_file():
            shutil.copy2(p, bdir / p.name)
    return bdir


def restore_backup(bdir):
    print(f"[ROLLBACK] 復元開始: {bdir}", flush=True)
    for p_str in glob.glob(str(SSH_DIR / "ssh_host_*")):
        p = Path(p_str)
        if p.is_file():
            p.unlink()
    for p in bdir.iterdir():
        if p.name == "sshd_config":
            shutil.copy2(p, SSHD_CONFIG)
        elif p.name.startswith("ssh_host_"):
            shutil.copy2(p, SSH_DIR / p.name)
    print("[ROLLBACK] 原状回復が完了しました。", flush=True)


def build_config(original_text, profile, hostkey_path):
    cleaned = []
    in_block = False
    for line in original_text.splitlines():
        st = line.strip()
        if st == BLOCK_START:
            in_block = True
            continue
        if st == BLOCK_END:
            in_block = False
            continue
        if in_block:
            continue
        if st and not st.startswith("#"):
            directive = re.split(r"[\s=]+", st, maxsplit=1)[0].lower()
            if directive in MANAGED_DIRECTIVES:
                cleaned.append(f"# [disabled-by-cnsa-migration] {line}")
                continue
        cleaned.append(line)

    block = [
        BLOCK_START,
        f"# Mode: {profile['mode']} | Generated: {datetime.datetime.now().isoformat(timespec='seconds')}",
        f"HostKey {hostkey_path}",
        f"HostKeyAlgorithms {profile['hostkey_alg']}",
        f"KexAlgorithms {profile['kex']}",
        f"Ciphers {profile['cipher']}",
    ]
    if profile["mac"]:
        block.append(f"MACs {profile['mac']}")
    block.extend([BLOCK_END, ""])
    return "\n".join(block + cleaned) + "\n"


def reload_sshd():
    for svc in ("sshd", "ssh"):
        if run_cmd(["systemctl", "is-active", "--quiet", svc], check=False).returncode == 0:
            run_cmd(["systemctl", "reload", svc])
            print(f"[OK] systemd サービス `{svc}` をリロードしました。", flush=True)
            return
    raise MigrationError("アクティブな sshd / ssh サービスが見つかりませんでした。")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", required=True)
    parser.add_argument("--allow-classical-kex", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--reload", action="store_true")
    args = parser.parse_args()

    if not args.dry_run and os.geteuid() != 0:
        print("[ERROR] 本番実行には root 権限が必要です。", flush=True)
        return 1

    try:
        ver = run_cmd(["ssh", "-V"], check=False)
        print(f"[INFO] OpenSSH Version: {(ver.stderr or ver.stdout).strip()}", flush=True)
        profile = resolve_profile(args.mode, args.allow_classical_kex)
    except Exception as e:
        print(f"[ERROR] {e}", flush=True)
        return 1

    new_key = SSH_DIR / profile["hostkey_filename"]
    print("=== 適用プロファイル ===", flush=True)
    print(f"  Mode              : {profile['mode']}", flush=True)
    print(f"  HostKey File      : {new_key}", flush=True)
    print(f"  HostKeyAlgorithms : {profile['hostkey_alg']}", flush=True)
    print(f"  KexAlgorithms     : {profile['kex']}", flush=True)
    print(f"  Ciphers           : {profile['cipher']}", flush=True)
    if profile["mac"]:
        print(f"  MACs              : {profile['mac']}", flush=True)

    if args.dry_run:
        print("\n[DRY-RUN] 検証完了。ファイル変更は行っていません。", flush=True)
        return 0

    bdir = create_backup()
    print(f"\n[OK] バックアップ完了: {bdir}", flush=True)

    try:
        for sfx in ("", ".pub"):
            t = Path(f"{new_key}{sfx}")
            if t.exists():
                t.unlink()

        cmd = ["ssh-keygen", "-q", "-t", profile["keygen_type"]]
        if profile["keygen_bits"]:
            cmd += ["-b", profile["keygen_bits"]]
        cmd += ["-N", "", "-f", str(new_key)]
        run_cmd(cmd)
        os.chmod(new_key, 0o600)
        os.chmod(Path(f"{new_key}.pub"), 0o644)
        print(f"[OK] 新規ホストキー生成完了: {new_key}", flush=True)

        keep = {new_key.name, f"{new_key.name}.pub"}
        removed = []
        for p_str in glob.glob(str(SSH_DIR / "ssh_host_*")):
            p = Path(p_str)
            if p.is_file() and p.name not in keep:
                p.unlink()
                removed.append(p.name)
        print(f"[OK] 旧ホストキー退避削除: {', '.join(removed) or 'なし'}", flush=True)

        updated = build_config(SSHD_CONFIG.read_text(encoding="utf-8"), profile, new_key)
        SSHD_CONFIG.write_text(updated, encoding="utf-8")
        print(f"[OK] {SSHD_CONFIG} 更新完了", flush=True)

        t_res = run_cmd(["sshd", "-t"], check=False)
        if t_res.returncode != 0:
            raise MigrationError(f"sshd -t 失敗:\n{t_res.stderr.strip()}")
        print("[OK] `sshd -t` 構文・鍵読み込み検証 OK", flush=True)

        fp = run_cmd(["ssh-keygen", "-lf", f"{new_key}.pub"])
        print(f"\n=== 新規ホストキー フィンガープリント ===\n  {fp.stdout.strip()}", flush=True)

        if args.reload:
            reload_sshd()
        else:
            print("\n[INFO] サービス未リロード。反映コマンド: sudo systemctl reload sshd", flush=True)
        return 0
    except Exception as e:
        print(f"\n[ERROR] 処理失敗: {e}", flush=True)
        restore_backup(bdir)
        return 1


if __name__ == "__main__":
    sys.exit(main())
"""


# =============================================================================
# ローカル Windows OpenSSH Server 用の差し替えロジック
# =============================================================================
def find_win_openssh_bin(name: str) -> str:
    default_dir = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "OpenSSH"
    candidate = default_dir / f"{name}.exe"
    if candidate.exists():
        return str(candidate)
    found = shutil.which(name)
    if found:
        return found
    raise RuntimeError(f"OpenSSH 実行ファイルが見つかりません: {name}.exe")


def is_windows_admin() -> bool:
    if platform.system() != "Windows":
        return os.geteuid() == 0
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def run_subprocess_hidden(cmd: list[str], check: bool = True) -> subprocess.CompletedProcess:
    kwargs = {
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "check": check,
    }
    if platform.system() == "Windows":
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
    return subprocess.run(cmd, **kwargs)


def run_local_windows_migration(
    mode: str,
    allow_classical_kex: bool,
    dry_run: bool,
    do_reload: bool,
    log_fn,
) -> None:
    if platform.system() != "Windows":
        raise RuntimeError("ローカル Windows モードは Windows 上でのみ実行できます。")
    if not dry_run and not is_windows_admin():
        raise RuntimeError("本番実行には管理者権限が必要です。exe を右クリックして『管理者として実行』してください。")

    ssh_exe = find_win_openssh_bin("ssh")
    keygen_exe = find_win_openssh_bin("ssh-keygen")
    sshd_exe = find_win_openssh_bin("sshd")

    ssh_dir = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "ssh"
    sshd_config = ssh_dir / "sshd_config"
    if not sshd_config.exists():
        raise RuntimeError(f"{sshd_config} が見つかりません。OpenSSH Server がインストールされているか確認してください。")

    ver = run_subprocess_hidden([ssh_exe, "-V"], check=False)
    log_fn(f"[INFO] Local OpenSSH: {(ver.stderr or ver.stdout).strip()}")

    def q_win(cat: str) -> list[str]:
        res = run_subprocess_hidden([ssh_exe, "-Q", cat], check=False)
        if res.returncode != 0:
            raise RuntimeError(f"ssh -Q {cat} failed: {res.stderr.strip()}")
        return [l.strip() for l in res.stdout.splitlines() if l.strip()]

    keys = q_win("key")
    kex_sup = set(q_win("kex"))
    ciphers = set(q_win("cipher"))
    macs_sup = set(q_win("mac"))

    if "aes256-gcm@openssh.com" not in ciphers:
        raise RuntimeError("aes256-gcm@openssh.com が未対応です。")

    if mode == "cnsa1-pqc-hybrid":
        if "ecdsa-sha2-nistp384" not in keys:
            raise RuntimeError("ecdsa-sha2-nistp384 が未対応です。")
        pqc_list = [
            "mlkem1024nistp384-sha384",
            "mlkem1024-sha384",
            "mlkem768x25519-sha256",
            "sntrup761x25519-sha512@openssh.com",
        ]
        selected_kex = [k for k in pqc_list if k in kex_sup]
        if allow_classical_kex and "ecdh-sha2-nistp384" in kex_sup:
            selected_kex.append("ecdh-sha2-nistp384")
        if not selected_kex:
            raise RuntimeError("利用可能な KEX が見つかりません。")
        macs = [m for m in ("hmac-sha2-512-etm@openssh.com", "hmac-sha2-512") if m in macs_sup]
        profile = {
            "mode": mode,
            "keygen_type": "ecdsa",
            "keygen_bits": "384",
            "hostkey_filename": "ssh_host_ecdsa_p384_key",
            "hostkey_alg": "ecdsa-sha2-nistp384",
            "kex": ",".join(selected_kex),
            "cipher": "aes256-gcm@openssh.com",
            "mac": ",".join(macs) if macs else None,
        }
    elif mode == "cnsa2":
        alg = next((c for c in ("ssh-mldsa-87", "ssh-mldsa87", "mldsa87") if c in keys), None)
        if not alg:
            raise RuntimeError("この Windows の OpenSSH は ML-DSA-87 ホストキーに未対応です。")
        kex = next((k for k in ("mlkem1024-sha384", "mlkem1024nistp384-sha384") if k in kex_sup), None)
        if not kex:
            raise RuntimeError("ML-KEM-1024 KEX が未対応です。")
        profile = {
            "mode": mode,
            "keygen_type": alg.removeprefix("ssh-"),
            "keygen_bits": None,
            "hostkey_filename": "ssh_host_mldsa87_key",
            "hostkey_alg": alg,
            "kex": kex,
            "cipher": "aes256-gcm@openssh.com",
            "mac": None,
        }
    else:
        if "ssh-mldsa44-ed25519" not in keys:
            raise RuntimeError("ssh-mldsa44-ed25519 は OpenSSH 10.6+ が必要です。")
        selected_kex = [k for k in ("mlkem1024nistp384-sha384", "mlkem1024-sha384", "mlkem768x25519-sha256") if k in kex_sup]
        if not selected_kex:
            raise RuntimeError("ML-KEM KEX が未対応です。")
        profile = {
            "mode": mode,
            "keygen_type": "mldsa44-ed25519",
            "keygen_bits": None,
            "hostkey_filename": "ssh_host_mldsa44_ed25519_key",
            "hostkey_alg": "ssh-mldsa44-ed25519",
            "kex": ",".join(selected_kex),
            "cipher": "aes256-gcm@openssh.com",
            "mac": None,
        }

    new_key = ssh_dir / profile["hostkey_filename"]
    hostkey_cfg_path = f"__PROGRAMDATA__/ssh/{profile['hostkey_filename']}"

    log_fn("=== 適用プロファイル (Local Windows) ===")
    log_fn(f"  Mode              : {profile['mode']}")
    log_fn(f"  HostKey File      : {new_key}")
    log_fn(f"  HostKeyAlgorithms : {profile['hostkey_alg']}")
    log_fn(f"  KexAlgorithms     : {profile['kex']}")
    log_fn(f"  Ciphers           : {profile['cipher']}")
    if profile["mac"]:
        log_fn(f"  MACs              : {profile['mac']}")

    if dry_run:
        log_fn("\n[DRY-RUN] 検証完了。ファイル変更は行っていません。")
        return

    # バックアップ
    ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    backup_dir = ssh_dir / "backups" / ts
    backup_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(sshd_config, backup_dir / "sshd_config")
    for p_str in glob.glob(str(ssh_dir / "ssh_host_*")):
        p = Path(p_str)
        if p.is_file():
            shutil.copy2(p, backup_dir / p.name)
    log_fn(f"\n[OK] バックアップ作成完了: {backup_dir}")

    try:
        for sfx in ("", ".pub"):
            t = Path(f"{new_key}{sfx}")
            if t.exists():
                t.unlink()

        cmd = [keygen_exe, "-q", "-t", profile["keygen_type"]]
        if profile["keygen_bits"]:
            cmd += ["-b", profile["keygen_bits"]]
        cmd += ["-N", "", "-f", str(new_key)]
        run_subprocess_hidden(cmd)

        # Windows 秘密鍵の NTFS ACL を SYSTEM と Administrators のみに限定（SID指定で言語非依存）
        run_subprocess_hidden([
            "icacls", str(new_key),
            "/inheritance:r",
            "/grant:r", "*S-1-5-18:(F)",
            "/grant:r", "*S-1-5-32-544:(F)",
        ])
        log_fn(f"[OK] 新規ホストキー生成 & ACL 保護完了: {new_key}")

        keep = {new_key.name, f"{new_key.name}.pub"}
        removed = []
        for p_str in glob.glob(str(ssh_dir / "ssh_host_*")):
            p = Path(p_str)
            if p.is_file() and p.name not in keep:
                p.unlink()
                removed.append(p.name)
        log_fn(f"[OK] 旧ホストキー退避削除: {', '.join(removed) or 'なし'}")

        # sshd_config 更新
        orig = sshd_config.read_text(encoding="utf-8-sig")
        cleaned = []
        in_block = False
        for line in orig.splitlines():
            st = line.strip()
            if st == BLOCK_START:
                in_block = True
                continue
            if st == BLOCK_END:
                in_block = False
                continue
            if in_block:
                continue
            if st and not st.startswith("#"):
                directive = re.split(r"[\s=]+", st, maxsplit=1)[0].lower()
                if directive in MANAGED_DIRECTIVES:
                    cleaned.append(f"# [disabled-by-cnsa-migration] {line}")
                    continue
            cleaned.append(line)

        block = [
            BLOCK_START,
            f"# Mode: {profile['mode']} | Generated: {datetime.datetime.now().isoformat(timespec='seconds')}",
            f"HostKey {hostkey_cfg_path}",
            f"HostKeyAlgorithms {profile['hostkey_alg']}",
            f"KexAlgorithms {profile['kex']}",
            f"Ciphers {profile['cipher']}",
        ]
        if profile["mac"]:
            block.append(f"MACs {profile['mac']}")
        block.extend([BLOCK_END, ""])
        sshd_config.write_text("\n".join(block + cleaned) + "\n", encoding="utf-8")
        log_fn(f"[OK] {sshd_config} 更新完了")

        # sshd -t 検証
        test_res = run_subprocess_hidden([sshd_exe, "-t", "-f", str(sshd_config)], check=False)
        if test_res.returncode != 0:
            raise RuntimeError(f"sshd -t 失敗:\n{test_res.stderr.strip()}")
        log_fn("[OK] `sshd -t` 検証に成功しました。")

        fp = run_subprocess_hidden([keygen_exe, "-lf", f"{new_key}.pub"])
        log_fn(f"\n=== 新規ホストキー フィンガープリント ===\n  {fp.stdout.strip()}")

        if do_reload:
            run_subprocess_hidden(["powershell", "-NoProfile", "-Command", "Restart-Service sshd"])
            log_fn("[OK] Windows サービス `sshd` を再起動しました。")
        else:
            log_fn("\n[INFO] サービス未再起動。反映コマンド (管理者 PowerShell): Restart-Service sshd")

    except Exception as e:
        log_fn(f"\n[ERROR] 処理失敗: {e}")
        log_fn(f"[ROLLBACK] バックアップから復元中: {backup_dir}")
        for p_str in glob.glob(str(ssh_dir / "ssh_host_*")):
            p = Path(p_str)
            if p.is_file():
                p.unlink()
        for p in backup_dir.iterdir():
            if p.name == "sshd_config":
                shutil.copy2(p, sshd_config)
            elif p.name.startswith("ssh_host_"):
                shutil.copy2(p, ssh_dir / p.name)
        log_fn("[ROLLBACK] 原状回復完了。")
        raise


# =============================================================================
# リモート Linux サーバー実行ロジック (Paramiko SSH)
# =============================================================================
def run_remote_linux_migration(
    host: str,
    port: int,
    username: str,
    auth_type: str,
    password: str,
    key_path: str,
    sudo_password: str,
    mode: str,
    allow_classical_kex: bool,
    dry_run: bool,
    do_reload: bool,
    log_fn,
) -> None:
    if paramiko is None:
        raise RuntimeError("`paramiko` が未インストールです。`pip install paramiko` を実行してください。")
    if not host or not username:
        raise RuntimeError("ホスト名とユーザー名を入力してください。")

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    connect_kwargs = {
        "hostname": host,
        "port": port,
        "username": username,
        "timeout": 15,
    }
    if auth_type == "key":
        if not key_path:
            raise RuntimeError("秘密鍵ファイルを選択してください。")
        connect_kwargs["key_filename"] = key_path
        if password:
            connect_kwargs["passphrase"] = password
    else:
        connect_kwargs["password"] = password

    log_fn(f"[INFO] {username}@{host}:{port} へ SSH 接続中...")
    client.connect(**connect_kwargs)
    log_fn("[OK] SSH 接続成功。")

    remote_script = f"/tmp/cnsa_hostkey_worker_{uuid.uuid4().hex}.py"
    try:
        sftp = client.open_sftp()
        try:
            with sftp.file(remote_script, "w") as rf:
                rf.write(REMOTE_LINUX_WORKER)
            sftp.chmod(remote_script, 0o600)
        finally:
            sftp.close()

        flags = [f"--mode {mode}"]
        if allow_classical_kex:
            flags.append("--allow-classical-kex")
        if dry_run:
            flags.append("--dry-run")
        if do_reload:
            flags.append("--reload")

        use_sudo = (username != "root") and (not dry_run)
        if use_sudo:
            cmd = f"sudo -S -p '' python3 -I {remote_script} {' '.join(flags)}"
        else:
            cmd = f"python3 -I {remote_script} {' '.join(flags)}"

        stdin, stdout, stderr = client.exec_command(cmd)
        if use_sudo:
            pw = sudo_password if sudo_password else password
            stdin.write(pw + "\n")
            stdin.flush()

        for line in iter(stdout.readline, ""):
            log_fn(line.rstrip("\r\n"))

        err_text = stderr.read().decode("utf-8", errors="replace").strip()
        exit_code = stdout.channel.recv_exit_status()
        if err_text:
            for eline in err_text.splitlines():
                log_fn(f"[STDERR] {eline}")

        if exit_code != 0:
            raise RuntimeError(f"リモート処理が異常終了しました (exit code={exit_code})")
    finally:
        try:
            client.exec_command(f"rm -f {remote_script}")
        except Exception:
            pass
        client.close()


# =============================================================================
# Tkinter GUI アプリケーション
# =============================================================================
class MigratorGUI:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title(APP_TITLE)
        self.root.geometry("820x700")
        self.root.minsize(740, 620)

        self.log_queue: queue.Queue[str] = queue.Queue()
        self.worker_running = False

        self._build_ui()
        self._poll_log_queue()

    def _build_ui(self):
        main = ttk.Frame(self.root, padding=12)
        main.pack(fill=tk.BOTH, expand=True)

        # --- 1. 接続先タブ ---
        self.notebook = ttk.Notebook(main)
        self.notebook.pack(fill=tk.X, pady=(0, 10))

        # タブ1: リモート Linux
        tab_remote = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(tab_remote, text="リモート Linux サーバー (SSH)")

        self.host_var = tk.StringVar()
        self.port_var = tk.StringVar(value="22")
        self.user_var = tk.StringVar(value="ubuntu")
        self.auth_var = tk.StringVar(value="password")
        self.pass_var = tk.StringVar()
        self.key_path_var = tk.StringVar()
        self.sudo_pass_var = tk.StringVar()

        ttk.Label(tab_remote, text="ホスト / IP:").grid(row=0, column=0, sticky=tk.W, pady=3)
        ttk.Entry(tab_remote, textvariable=self.host_var, width=32).grid(row=0, column=1, sticky=tk.EW, padx=(6, 14), pady=3)
        ttk.Label(tab_remote, text="ポート:").grid(row=0, column=2, sticky=tk.W, pady=3)
        ttk.Entry(tab_remote, textvariable=self.port_var, width=8).grid(row=0, column=3, sticky=tk.W, padx=(6, 0), pady=3)

        ttk.Label(tab_remote, text="ユーザー名:").grid(row=1, column=0, sticky=tk.W, pady=3)
        ttk.Entry(tab_remote, textvariable=self.user_var, width=24).grid(row=1, column=1, sticky=tk.EW, padx=(6, 14), pady=3)

        auth_frame = ttk.Frame(tab_remote)
        auth_frame.grid(row=1, column=2, columnspan=2, sticky=tk.W, pady=3)
        ttk.Radiobutton(auth_frame, text="パスワード認証", variable=self.auth_var, value="password", command=self._toggle_auth).pack(side=tk.LEFT)
        ttk.Radiobutton(auth_frame, text="秘密鍵認証", variable=self.auth_var, value="key", command=self._toggle_auth).pack(side=tk.LEFT, padx=(10, 0))

        self.pass_label = ttk.Label(tab_remote, text="パスワード:")
        self.pass_label.grid(row=2, column=0, sticky=tk.W, pady=3)
        ttk.Entry(tab_remote, textvariable=self.pass_var, show="*", width=32).grid(row=2, column=1, sticky=tk.EW, padx=(6, 14), pady=3)

        ttk.Label(tab_remote, text="sudo パスワード:").grid(row=2, column=2, sticky=tk.W, pady=3)
        ttk.Entry(tab_remote, textvariable=self.sudo_pass_var, show="*", width=20).grid(row=2, column=3, sticky=tk.EW, padx=(6, 0), pady=3)

        ttk.Label(tab_remote, text="秘密鍵ファイル:").grid(row=3, column=0, sticky=tk.W, pady=3)
        self.key_entry = ttk.Entry(tab_remote, textvariable=self.key_path_var, state="disabled")
        self.key_entry.grid(row=3, column=1, columnspan=2, sticky=tk.EW, padx=(6, 6), pady=3)
        self.key_btn = ttk.Button(tab_remote, text="参照...", command=self._browse_key, state="disabled")
        self.key_btn.grid(row=3, column=3, sticky=tk.W, pady=3)

        ttk.Label(
            tab_remote,
            text="※ sudo パスワードが空欄の場合はログインパスワードを使用します。",
            foreground="#555555",
        ).grid(row=4, column=0, columnspan=4, sticky=tk.W, pady=(4, 0))
        tab_remote.columnconfigure(1, weight=1)

        # タブ2: ローカル Windows
        tab_local = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(tab_local, text="ローカル Windows OpenSSH Server")

        local_ssh_dir = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "ssh"
        admin_status = "管理者権限あり (実行可能)" if is_windows_admin() else "管理者権限なし (本番実行時は『管理者として実行』が必要)"
        ttk.Label(tab_local, text=f"対象ディレクトリ: {local_ssh_dir}").pack(anchor=tk.W, pady=3)
        ttk.Label(tab_local, text=f"現在の権限状態  : {admin_status}").pack(anchor=tk.W, pady=3)
        ttk.Label(
            tab_local,
            text="※ 生成した秘密鍵には SYSTEM / Administrators のみアクセス可能な NTFS ACL を自動設定します。",
            foreground="#555555",
        ).pack(anchor=tk.W, pady=(6, 0))

        # --- 2. 暗号プロファイル設定 ---
        prof_frame = ttk.LabelFrame(main, text="暗号プロファイル設定", padding=10)
        prof_frame.pack(fill=tk.X, pady=(0, 10))

        self.mode_display_var = tk.StringVar(value=MODE_OPTIONS[0][1])
        ttk.Label(prof_frame, text="移行モード:").grid(row=0, column=0, sticky=tk.W, pady=3)
        mode_combo = ttk.Combobox(
            prof_frame,
            textvariable=self.mode_display_var,
            values=[label for _, label in MODE_OPTIONS],
            state="readonly",
            width=68,
        )
        mode_combo.grid(row=0, column=1, sticky=tk.EW, padx=(8, 0), pady=3)
        prof_frame.columnconfigure(1, weight=1)

        self.allow_classical_kex_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            prof_frame,
            text="古典 KEX フォールバック (ecdh-sha2-nistp384) を末尾に残す（古いクライアントとの互換性維持）",
            variable=self.allow_classical_kex_var,
        ).grid(row=1, column=0, columnspan=2, sticky=tk.W, pady=(6, 2))

        self.reload_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            prof_frame,
            text="sshd -t 検証成功後に sshd サービスを自動でリロード / 再起動する",
            variable=self.reload_var,
        ).grid(row=2, column=0, columnspan=2, sticky=tk.W, pady=2)

        # --- 3. 操作ボタン ---
        btn_frame = ttk.Frame(main)
        btn_frame.pack(fill=tk.X, pady=(0, 8))

        self.dry_btn = ttk.Button(btn_frame, text="ドライラン（環境チェックのみ）", command=lambda: self._start_task(dry_run=True))
        self.dry_btn.pack(side=tk.LEFT, padx=(0, 8))

        self.exec_btn = ttk.Button(btn_frame, text="ホストキー差し替えを実行", command=lambda: self._start_task(dry_run=False))
        self.exec_btn.pack(side=tk.LEFT, padx=(0, 8))

        ttk.Button(btn_frame, text="ログをクリア", command=self._clear_log).pack(side=tk.RIGHT)

        # --- 4. 実行ログ ---
        log_frame = ttk.LabelFrame(main, text="実行ログ", padding=6)
        log_frame.pack(fill=tk.BOTH, expand=True)

        self.log_text = scrolledtext.ScrolledText(log_frame, state="disabled", font=("Consolas", 9), wrap=tk.WORD)
        self.log_text.pack(fill=tk.BOTH, expand=True)

    def _toggle_auth(self):
        is_key = self.auth_var.get() == "key"
        self.pass_label.config(text="パスフレーズ(任意):" if is_key else "パスワード:")
        state = "normal" if is_key else "disabled"
        self.key_entry.config(state=state)
        self.key_btn.config(state=state)

    def _browse_key(self):
        path = filedialog.askopenfilename(title="SSH 秘密鍵を選択")
        if path:
            self.key_path_var.set(path)

    def _selected_mode_key(self) -> str:
        cur = self.mode_display_var.get()
        for key, label in MODE_OPTIONS:
            if label == cur:
                return key
        return "cnsa1-pqc-hybrid"

    def _log(self, msg: str):
        self.log_queue.put(msg)

    def _clear_log(self):
        self.log_text.config(state="normal")
        self.log_text.delete("1.0", tk.END)
        self.log_text.config(state="disabled")

    def _poll_log_queue(self):
        try:
            while True:
                msg = self.log_queue.get_nowait()
                self.log_text.config(state="normal")
                self.log_text.insert(tk.END, msg + "\n")
                self.log_text.see(tk.END)
                self.log_text.config(state="disabled")
        except queue.Empty:
            pass
        self.root.after(80, self._poll_log_queue)

    def _set_running(self, running: bool):
        self.worker_running = running
        state = "disabled" if running else "normal"
        self.dry_btn.config(state=state)
        self.exec_btn.config(state=state)

    def _start_task(self, dry_run: bool):
        if self.worker_running:
            return

        is_remote = self.notebook.index(self.notebook.select()) == 0
        mode = self._selected_mode_key()

        if not dry_run:
            target_desc = f"リモートサーバー ({self.host_var.get()})" if is_remote else "この PC の Windows OpenSSH Server"
            ok = messagebox.askyesno(
                "実行確認",
                f"{target_desc} の SSH ホストキーと sshd_config を書き換えます。\n"
                f"モード: {mode}\n\n"
                "※ 念のため、別ターミナルで既存の SSH セッションを開いたまま実行してください。\n"
                "続行しますか？",
            )
            if not ok:
                return

        self._set_running(True)
        self._log("-" * 72)
        self._log(f"[START] {'DRY-RUN' if dry_run else '本番実行'} 開始 ({datetime.datetime.now().strftime('%H:%M:%S')})")

        def worker():
            try:
                if is_remote:
                    try:
                        port = int(self.port_var.get().strip())
                    except ValueError:
                        raise RuntimeError("ポート番号は数値で指定してください。")
                    run_remote_linux_migration(
                        host=self.host_var.get().strip(),
                        port=port,
                        username=self.user_var.get().strip(),
                        auth_type=self.auth_var.get(),
                        password=self.pass_var.get(),
                        key_path=self.key_path_var.get().strip(),
                        sudo_password=self.sudo_pass_var.get(),
                        mode=mode,
                        allow_classical_kex=self.allow_classical_kex_var.get(),
                        dry_run=dry_run,
                        do_reload=self.reload_var.get(),
                        log_fn=self._log,
                    )
                else:
                    run_local_windows_migration(
                        mode=mode,
                        allow_classical_kex=self.allow_classical_kex_var.get(),
                        dry_run=dry_run,
                        do_reload=self.reload_var.get(),
                        log_fn=self._log,
                    )
                self._log("[DONE] 正常に完了しました。")
            except Exception as e:
                self._log(f"[FAILED] {e}")
            finally:
                self.root.after(0, lambda: self._set_running(False))

        threading.Thread(target=worker, daemon=True).start()


def main():
    root = tk.Tk()
    try:
        ttk.Style().theme_use("vista" if platform.system() == "Windows" else "clam")
    except Exception:
        pass
    MigratorGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
