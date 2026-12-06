# gcp-id-token

English | [日本語](README_jp.md)

A command that signs in to Google in the browser and prints only the ID token to stdout.
It is meant to be called from aws-vault's `web_identity_token_process` to assume an AWS IAM role with a Google ID token (`AssumeRoleWithWebIdentity`).

## How it works

It receives the ID token directly from the authorization response using the OAuth 2.0 / OpenID Connect implicit flow (`response_type=id_token`, `response_mode=form_post`).

- Starts a local HTTP server on `127.0.0.1:<port>`, opens the browser, and receives the ID token POSTed by Google
- Verifies `state` and `nonce`, then prints only the ID token to stdout (without a trailing newline)
- Prompts and errors go to stderr
- Times out after 300 seconds

Since it only obtains an ID token, no client secret is required, and no access token or refresh token is obtained or stored.
This command does not store any credentials on disk, and the ID token cannot be used to call Google APIs.
Even if the ID token leaks, it can only be used to assume the role until it expires (1 hour).
The ID token signature is verified by AWS STS, so this command does not verify it.

## Installation

With `go install`:

```sh
go install github.com/ngyuki/gcp-id-token@latest
```

With [mise](https://mise.jdx.dev/):

```sh
mise use -g github:ngyuki/gcp-id-token
```

## Google setup

- Create an OAuth client of type "Web application" in the Google Cloud Console (the "Desktop app" type does not accept the implicit flow)
- Add `http://127.0.0.1:8765` to the authorized redirect URIs (no trailing slash; it must match exactly)
    - If you change `-port`, register that port instead

## Usage

```sh
gcp-id-token -client-id <CLIENT_ID> [-port 8765] [-login-hint you@example.com]
```

- `-client-id`
    - Google OAuth client ID (required)
- `-port`
    - Loopback port registered as the redirect URI (default 8765)
- `-login-hint`
    - Email address of the Google account to sign in with (optional)
- `-version`
    - Print the version and exit

You can inspect the payload of the obtained token as follows.

```sh
gcp-id-token -client-id <CLIENT_ID> | cut -d. -f2 | base64 -d 2>/dev/null
```

## Example IAM role trust policy

Google (`accounts.google.com`) is a built-in identity provider in AWS, so you can specify it as `Federated` without creating an IAM OIDC provider.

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
    - The OAuth client ID. Always specify it so that tokens issued for other clients cannot assume the role
- `accounts.google.com:sub`
    - The user ID of the Google account allowed to assume the role. Without it, any Google account that can sign in to the client can assume the role
    - To find the user ID, print the payload as shown above and check the `sub` value

## aws-vault configuration example

Add the following to `~/.aws/config`.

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
