# gcp-id-token

[English](README.md) | 日本語

Google にブラウザでサインインし、ID トークンだけを標準出力に出すコマンド。
aws-vault の `web_identity_token_process` から呼び、Google の ID トークンで AWS の IAM ロールを引き受ける（`AssumeRoleWithWebIdentity`）ために使う。

## 仕組み

OAuth 2.0 / OpenID Connect の implicit フロー（`response_type=id_token`, `response_mode=form_post`）で、ID トークンを認可レスポンスから直接受け取る。

- `127.0.0.1:<port>` でローカルの HTTP サーバーを立ててブラウザを開き、Google から POST される ID トークンを受け取る
- `state` と `nonce` を検証してから、ID トークンだけを標準出力に出す（末尾改行なし）
- 案内メッセージやエラーは標準エラーに出す
- タイムアウトは 300 秒

ID トークンを得るだけなので、client secret は不要で、アクセストークンやリフレッシュトークンも取得・保存しない。
このコマンドはディスクに認証情報を保存せず、ID トークンで Google API を操作することもできない。
ID トークンが漏れた場合でも、悪用できるのは有効期限（1 時間）内のロールの引き受けに限られる。
ID トークンの署名は AWS STS が検証するので、このコマンドでは検証しない。

## インストール

`go install` を使う場合:

```sh
go install github.com/ngyuki/gcp-id-token@latest
```

[mise](https://mise.jdx.dev/) を使う場合:

```sh
mise use -g github:ngyuki/gcp-id-token
```

## Google 側の準備

- Google Cloud Console で OAuth クライアントを「ウェブアプリケーション」型で作る（デスクトップアプリ型は implicit フローを受け付けない）
- 承認済みのリダイレクト URI に `http://127.0.0.1:8765` を登録する（末尾スラッシュなし。完全一致が必要）
    - `-port` を変える場合はそのポートで登録する

## 使い方

```sh
gcp-id-token -client-id <CLIENT_ID> [-port 8765] [-login-hint you@example.com]
```

- `-client-id`
    - Google OAuth クライアント ID（必須）
- `-port`
    - リダイレクト URI として登録したループバックのポート（デフォルト 8765）
- `-login-hint`
    - サインインする Google アカウントのメールアドレス（任意）
- `-version`
    - バージョンを表示して終了する

取得したトークンのペイロードは次のように確認できる。

```sh
gcp-id-token -client-id <CLIENT_ID> | cut -d. -f2 | basenc -d --base64url
```

## IAM ロールの信頼ポリシーの例

Google（`accounts.google.com`）は AWS に組み込みの ID プロバイダーなので、IAM の OIDC プロバイダーを作らずに `Federated` に指定できる。

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "Federated": "accounts.google.com"
      },
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringEquals": {
          "accounts.google.com:aud": "<CLIENT_ID>",
          "accounts.google.com:sub": [
            "<GOOGLE_USER_ID>"
          ]
        }
      }
    }
  ]
}
```

- `accounts.google.com:aud`
    - OAuth クライアント ID。他のクライアント向けに発行されたトークンで引き受けられないよう必ず指定する
- `accounts.google.com:sub`
    - 引き受けを許可する Google アカウントのユーザー ID。指定しないと、そのクライアントでサインインできる任意の Google アカウントで引き受けられてしまう
    - ユーザー ID は上記の手順でペイロードを表示し、`sub` の値を確認する

## aws-vault の設定例

`~/.aws/config` に次のように書く。

```ini
[profile google-dev]
region = ap-northeast-1
role_arn = arn:aws:iam::123456789012:role/foo
role_session_name = your-name
web_identity_token_process = gcp-id-token -client-id <CLIENT_ID>
```

```sh
aws-vault exec google-dev -- aws sts get-caller-identity
```
