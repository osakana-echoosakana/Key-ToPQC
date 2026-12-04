# SSH HostKey Migrator (CNSA 1.0 + PQC KEX / CNSA 2.0)

Ed25519 や RSA などの SSH ホストキーを、CNSA 1.0（ECDSA P-384）+ PQC 鍵交換（ML-KEM ハイブリッド）維持、または CNSA 2.0（ML-DSA-87）対応キーへ安全に差し替える GUI ツールです。

## 対応ターゲット
- **リモート Linux サーバー (SSH)**: バックアップ、鍵生成、`sshd -t` 検証、失敗時の自動ロールバックをリモート側で完結実行
- **ローカル Windows OpenSSH Server**: `C:\ProgramData\ssh` を対象に差し替え（SID 指定の `icacls` 権限設定付き）

## ローカル実行・ビルド (Windows)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# GUI をそのまま起動
python ssh_cnsa_migrator_gui.py

# 単一 .exe へビルド
pyinstaller --onefile --windowed --name SSH_CNSA_Migrator `
  --collect-all paramiko --collect-all cryptography `
  ssh_cnsa_migrator_gui.py
```

## GitHub Actions での自動ビルド

- `main` ブランチへプッシュすると、Actions の **Artifacts** に `SSH_CNSA_Migrator.exe` と `SHA256SUMS.txt` が自動出力されます。
- タグをプッシュすると **GitHub Releases** に自動公開されます。

```bash
git tag v1.0.0
git push origin v1.0.0
```
