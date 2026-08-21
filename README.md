# 機密ファイル共有システム（クラウドセキュリティ教材）

第1～7回で共通利用する最小教材です。Go + SQLite + HTMLテンプレートで動作し、EC2/S3/IAM/SG/HTTPS/監査ログを段階的に学べます。

## 0. 前提
Amazon Linux 2023 を想定。SQLiteドライバのビルドにgccが必要です。

```bash
sudo dnf install -y git golang gcc sqlite
```

## 1. 初回起動（S3なしでも確認可能）

```bash
git clone <教師のGitHub URL>
cd secure-file-system
go mod tidy
go run scripts/init_db.go
AUTHZ_MODE=good go run main.go
```

ブラウザから `http://EC2のパブリックIPv4:8080` にアクセスします（授業でSGを開けている場合のみ）。

教材アカウント:
- user01 / User01Pass!
- user02 / User02Pass!
- admin01 / Admin01Pass!

## 2. 第2回 認可 BAD / GOOD

BAD:
```bash
AUTHZ_MODE=bad go run main.go
```
user01でログインし、`/files/2` や `/files/3` へのアクセスを確認します。教材用の意図的な脆弱状態です。インターネットへ公開した本番環境では使用しないでください。

GOOD:
```bash
AUTHZ_MODE=good go run main.go
```
同じアクセスを行い、403になることを確認します。

## 3. 第3回 Security Group
プログラムは変更しません。8080を直接公開した状態と、nginxだけを公開して8080を外部公開しない状態を比較します。

## 4. 第4回 S3 + IAMロール
S3バケットに次のキーで教材ファイルを配置します。
- files/info.txt
- files/training.txt
- files/admin.txt

EC2にS3読み取り用IAMロールを付与し、アクセスキーをコードへ保存しません。

```bash
export S3_BUCKET=<バケット名>
AUTHZ_MODE=good go run main.go
```

## 5. 第5回 HTTPS
nginxをリバースプロキシとして配置し、TLS終端を行います。HTTPS化後はCookieのSecure属性も有効化します。

```bash
export COOKIE_SECURE=true
```

## 6. 第6回 監査ログ
操作後に確認します。

```bash
cat audit.log
```

記録例: LOGIN_SUCCESS / LOGIN_FAILED / FILE_VIEW / FILE_DOWNLOAD / ACCESS_DENIED / ADMIN_DENIED / LOGOUT

## 7. 第7回 総合確認
認証・認可、SG、S3非公開、IAMロール、HTTPS、監査ログを順番に確認します。

## 教材上の注意
- `AUTHZ_MODE=bad` は授業で認可不備を再現するためだけの意図的な脆弱モードです。
- BADモードは閉じた授業用環境でのみ使用してください。
- サンプルのセッション管理は教材簡略化のためメモリ内です。再起動するとログイン状態は消えます。
- 本教材は実システムの完全なセキュリティ実装例ではなく、各対策の役割を理解するための最小教材です。
