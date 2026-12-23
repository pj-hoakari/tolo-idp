# IdP / Authorization Server Token Exchange 仕様

## 1. 目的

本仕様は、IdP / Authorization Server におけるユーザー認証後の `tenant_access` token 発行、および `tenant_access` token から `event_access` token への OAuth2 Token Exchange を定義する。

本仕様は IdP / Authorization Server の仕様であり、BFF、Browser、フロントエンド、ログイン画面、テナント選択UI、Resource Server の詳細実装は対象外とする。

---

## 2. 適用範囲

### 2.1 扱うもの

```text
- ユーザー認証後の tenant_access token 発行
- tenant_access token の claim
- tenant_access → event_access の Token Exchange
- event_access token の claim
- client 認可
- relation service 参照
- relation service 参照結果の短期キャッシュ
- relation service キャッシュの内部パージ API
- audience 検証
- resource 検証
- scope 検証
- JWT 発行
- JWT 失効方針
- ESP カメラの Device Authorization Grant とデバイス認可
- 監査ログ
- エラー方針
```

### 2.2 扱わないもの

```text
- BFF 仕様
- Browser 仕様
- フロントエンド仕様
- ログイン画面
- email 入力後のテナント選択 UI
- Resource Server の詳細実装
```

---

## 3. 前提

Authorization Server は REST API を用いてユーザー認証を行う。

Authorization Code フローでは、認可要求の `resource` で指定した tenant の文脈を持つ `tenant_access` token を JWT access token として発行する。ログイン状態から tenant を補わない。

本仕様では `login` token は定義しない。

本仕様における Token Exchange は、`tenant_access` token を subject token として、`event_access` token を発行する処理のみを対象とする。

---

## 4. ログイン API

### 4.1 ログイン

```http
POST /api/login
Content-Type: application/json

{
  "username": "user-123",
  "password": "password",
  "challenge": "<認可 endpoint が発行した login challenge>"
}
```

`/api/login` は未認証で呼び出せる。呼び出すのは Web のログイン画面だけとし、OIDC client には呼び出させない。現行実装ではアプリケーション API の CSRF 検証は無効化する。

Authorization Server は以下を確認する。

```text
- challenge が発行済みで、期限内で、まだ認証されていない
- challenge と組にした認可要求の tenant resource から tenant を決める
- (tenant, username) で特定した IdP 内の user の password が一致する
- relation service 上で user が tenant に所属している（registration の認可要求（11.3）の challenge では確認しない）
```

tenant は challenge だけから決め、本文の `tenantId` などからは受け取らない。

成功時は Spring Security セッションを作成し、challenge をこのログインで認証済みにする。セッションに tenant を保存しない。

レスポンス:

```json
{
  "sub": "71c68dc1-2c72-45ac-a191-1c47c1551011",
  "username": "user-123",
  "tenantId": "0123456789abcdef",
  "resource": "https://api.example.com/tenants/0123456789abcdef",
  "authorities": ["ROLE_USER"]
}
```

challenge が未知・期限切れ・認証済みの場合と本文が不正な場合は `400 Bad Request`、認証失敗は `401 Unauthorized`、tenant 不許可は `403 Forbidden` とする。Web のログイン画面は `401` だけを資格情報の誤りとして扱い、ほかの失敗では認可をやり直させる。認証失敗では challenge を認証済みにしないので、同じ challenge で再入力できる。

ログイン成功時には、パスワードを検証した時刻とログインごとの識別子をサーバー側で記録する。認証時刻は ID Token の `auth_time` に使い、Refresh Token による更新でも元の認証時刻を維持する。token の更新を再ログインとして扱わない。

### 4.1.1 ユーザーの識別

ユーザーは `(tenant_id, username)` の組で一意に管理する。`username` はテナント内のログイン名であり、別テナントには同じ値を登録できる。ユーザー作成時に UUID v4 のサロゲートキー `id` を発行し、`idp_users.id` を主キーとする。パスワードやログイン名を更新しても `id` は変わらず、削除後の再作成では新しい `id` を発行する。

権限は `idp_user_authorities.user_id` から主キーを参照する。認証済みセッションの principal、保存済み authorization / consent の principal_name、access token と ID Token の `sub`、UserInfo の `sub` にはサロゲートキーを使う。ログインレスポンスも `sub`、`username`、`tenantId` を返す。Relation Service へは `(tenantId, sub)` を渡し、username を渡さない。

ログイン時のユーザー検索・存在確認・作成・更新・削除には tenantId を必須とする。ログインでは challenge から決めた tenant を使う。tenantId のない username 単独の検索は拒否する。パスワードは同じ username でもテナントごとに独立し、無効なユーザーはログインできない。ログインのユーザー別レート制限も challenge から決めた tenantId と username の組ごとに分離する。challenge が未知・期限切れ・認証済みの要求には、IP 単位の制限だけを適用する。

開発用 seed は `tolo-idp.seed.users-file` が指す JSON で定義する。dev-jvm / dev-native が指定する `classpath:seed/users.json` は `(0123456789abcdef, user-123)` を作り、その内部主キーは `71c68dc1-2c72-45ac-a191-1c47c1551011` とする。Relation Service 側の seed userId もこの内部主キーとする。seed のユーザーは `/api/signup` と同じ検証・パスワードハッシュ化・権限付与で作成し、JSON の `id` は必須の canonical UUID とする。

V6 は未リリースの開発用スキーマ変更としてユーザーテーブルを作り直す。旧テーブルには tenantId がないため所属を推測せず、旧ユーザー・権限・対応する authorization / consent・relation cache を削除する。開発用ユーザーは seed で再作成する。DB 以外の移行・旧識別方式との互換性対応は行わない。

### 4.1.2 UserInfo

`GET /userinfo` は `openid` scope を持つ有効な OIDC access token を Bearer 認証で受け付ける。`sub` は UUID の user ID とする。

access token に `profile` scope が含まれる場合、現在の username を `preferred_username` として返す。username の変更は次の UserInfo 参照から反映する。対象ユーザーが存在しない、または無効な場合は `invalid_token` とする。`profile` がない場合は `sub` のみを返す。Refresh Token で `profile` を除外した場合もログイン名は返さない。

認証失敗時は `401 Unauthorized` と `WWW-Authenticate: Bearer error="invalid_token"` を返す。`openid` scope が不足する場合は `403 Forbidden` と Bearer challenge の `insufficient_scope` を返す。

`profile` は client の登録 scope に明示的に含める。tenant_access では role 判定から除外し、event_access では許可しない。ユーザーの一意な識別には変更可能な `preferred_username` ではなく `sub` を使う。ID Token に `preferred_username` は追加しない。

```json
{
  "sub": "71c68dc1-2c72-45ac-a191-1c47c1551011",
  "preferred_username": "user-123"
}
```

### 4.1.3 OIDC の認可要求と login challenge

ログイン画面とエラー画面は Web が提供し、IdP は画面を提供しない。IdP はリダイレクトと JSON だけを返す。ログイン画面の URL は `tolo-idp.login.page-url`、エラー画面の URL は `tolo-idp.login.error-page-url` に設定する。

認可 endpoint は最初に client と redirect URI を検証する。redirect URI の安全性を確認できた要求の失敗は、その URI に `error` と要求時の `state` を付けて返す。client へ返せない失敗（未登録または欠けた client、登録外の redirect URI など）は、エラー画面へ `error=<エラーコード>` だけを付けてリダイレクトする。要求の redirect URI、`state`、そのほかの要求の値はエラー画面の URL に含めない。

認可要求は `resource` に 12.2 節の tenant resource を1つ指定する。省略した要求は `invalid_request`、形式や host が許可されない要求は `invalid_target` とする。tenant はこの `resource` だけから決め、ログイン状態から補わない。tenant / membership 不許可は `access_denied` とし、詳細な理由は返さない。token endpoint の発行拒否は従来どおり `invalid_grant` とする。

ログイン状態がない要求、ログインしたユーザーが要求の tenant のユーザーでない要求、再ログインが必要な要求には、一回限りの login challenge を発行する。registration の認可要求（11.3）も同じとし、別の tenant のログイン状態をログイン済みとして扱わない。発行の前に、client policy、`resource`、`audience`、OIDC のパラメータを検証する。registration の認可要求では、招待トークンまたは所有権取得トークン（11.3）も検証する。membership と role による scope の検証は、ログイン後に要求を再開したときに行う。IdP は challenge を元の認可要求のパラメータと組にして保存し、ブラウザを `<ログイン画面の URL>?challenge=<challenge>` へ `302` でリダイレクトする。ほかのパラメータは付けない。保存するパラメータに `invitation_token` と `ownership_claim_token` は含めない。

challenge は 256 bit の乱数を base64url で表した値とし、発行から10分で期限が切れる。IdP は challenge の SHA-256 ハッシュだけを DB の `idp_login_challenge` に保存し、challenge の値をログに出さない。期限切れの challenge は次の challenge を発行するときに削除する。保存する認可要求は JSON で 8 KiB までとし、超える要求には challenge を発行せず、エラー画面へ `error=invalid_request` でリダイレクトする。

Web のログイン画面は資格情報と challenge を `/api/login`（4.1 節）へ送り、成功したらブラウザで `<authorization_endpoint>?challenge=<challenge>` を開く。認可 endpoint はこの要求で `challenge` だけを受け付け、次をすべて満たすときに challenge を使用済みにして、保存した元の認可要求を同じ検証で再開する。

```text
- challenge が期限内で、まだ使われていない
- challenge が /api/login で認証済みである
- challenge を認証したログインが、現在のセッションのログインである
```

満たさない要求と、`challenge` 以外のパラメータを伴う要求は、元の認可要求を再開せず、エラー画面へ `error=invalid_challenge` でリダイレクトする。client の redirect URI へは返さない。照合に失敗した challenge は使用済みにしない。

`prompt=login` と `max_age=0` は、ログイン状態があっても新しい challenge を発行する。その challenge を認証して再開した要求だけが満たし、ほかの challenge の認証や以前のログインでは満たさない。正の `max_age` は認証からの経過秒数を検証し、超過時は新しい challenge を発行する。再開した要求では経過秒数を改めて検証しない。負数、小数、空値、重複、整数の範囲を超える `max_age` は `invalid_request` とする。`prompt=none` でログインや再ログインが必要な場合は、challenge を発行せず `login_required` を返す。`none` と他の prompt 値の併用は拒否する。再開した要求の ID Token の `auth_time` は、challenge を認証したログインの時刻とする。

challenge の発行、認証、使用、拒否は、`login_challenge_issued`、`login_challenge_authenticated`、`login_challenge_consumed`、`login_challenge_rejected` の構造化ログに記録する。challenge は値ではなくハッシュ（`challenge_id`）で識別する。

challenge は DB に保存するので、どの IdP インスタンスでも照合できる。ログイン状態は各インスタンスのメモリ上のセッションに保存するので、複数のインスタンスで動かす場合は、セッションを1つのインスタンスに固定するか共有する。

`id_token_hint` は署名、issuer、対象 client、ID Token の形式を検証する。過去に発行された期限切れ ID Token も hint として受け付けるが、access token や署名不正の値は受け付けない。hint の `sub` と認証済みユーザーが異なる場合は `login_required` とし、別ユーザーの token を発行しない。

`nonce` は省略可能とし、指定時は単一の文字列を要求する。重複は認可コード発行前に `invalid_request` とする。空文字列は省略と同じ扱いにする。空白を含む値はそのまま受け付け、変更せず ID Token の `nonce` に含める。

同意画面とアカウント選択画面は提供しない。認証済み要求の `prompt=consent` は `consent_required`、`prompt=select_account` は `account_selection_required` とし、要求された対話を省略して認可コードを発行しない。未知の prompt 値は `invalid_request` とする。再ログインが必要な要求では、先に challenge でログインさせ、再開した要求にこれらのエラーを返す。

OIDC Request Object は提供しない。`request` を指定した OIDC 認可要求は `request_not_supported`、`request_uri` を指定した OIDC 認可要求は `request_uri_not_supported` とし、外側のパラメータだけで認可を続行しない。Discovery の `request_parameter_supported` と `request_uri_parameter_supported` は明示的に `false` とする。

認可応答は query 形式のみ提供する。`response_mode` の省略または単一の `query` を受け付け、それ以外の値・空値・重複は `invalid_request` とする。Discovery の `response_modes_supported` は `["query"]` とし、未対応形式の要求を query 形式へ暗黙に変更しない。

### 4.1.4 ログイン状態の cookie、CORS、転送ヘッダ

IdP のログイン状態は Spring Security のセッションに保持し、セッションの cookie 名を `__Host-tolo_idp_session` とする。cookie には `Secure`、`HttpOnly`、`SameSite=Lax`、`Path=/` を付け、`Domain` を付けない。dev-jvm / dev-native プロファイルは平文の HTTP で動かすので、cookie 名を `tolo_idp_session` とし、`Secure` を付けない。

`/api/login` の CORS は `tolo-idp.login.page-url` のオリジン（Web のルートドメイン）だけを許可する。許可するのは資格情報付きの `POST` と `content-type` ヘッダで、preflight にも同じ条件で応答する。tenant のサブドメインなど、ほかのオリジンは許可しない。

送信元の IP アドレスと scheme は Tomcat の RemoteIpValve（`server.forward-headers-strategy=native`）で決める。`X-Forwarded-For` と `X-Forwarded-Proto` は `server.tomcat.remoteip.internal-proxies` に一致する接続元から届いたときだけ使い、ほかの接続元から届いた値は無視する。既定値は Spring Boot のプライベートアドレス帯なので、本番では前段の ingress のアドレスに絞る。ログインのレート制限はこうして決めた送信元 IP ごとに数える。

### 4.1.5 サインアップ

```http
POST /api/signup
Content-Type: application/json

{
  "username": "owner-1",
  "password": "correct horse",
  "challenge": "<registration の認可要求で発行した login challenge>"
}
```

`/api/signup` は未認証で呼び出せる。呼び出すのは Web のサインアップ画面だけとする。CORS とレート制限は `/api/login` と同じ扱いにする。

challenge は、scope が `tenant.join` だけの認可要求（11.3）で発行した、期限内でまだ認証されていないものに限る。tenant_access の認可要求の challenge は受け付けない。ユーザーは challenge と組にした認可要求の tenant に作り、本文の `tenantId` などからは受け取らない。

`username` は空白と制御文字を含まない 1〜50 文字、`password` は 8 文字以上かつ 72 バイト以下とする。IdP は新しい `sub`（4.1.1）を発行してユーザーを作り、relation service には問い合わせない。所属はまだない。

成功時は 4.1 のログインと同じくセッションを作成し、challenge をこのサインアップで認証済みにする。レスポンスは `201 Created` とし、本文は 4.1 のログインレスポンスと同じ形にする。Web はその後、4.1.3 と同じく認可 endpoint で challenge を使って要求を再開する。

challenge が不正な場合と本文が不正な場合は `400 Bad Request`、同じ tenant に同じ `username` がある場合は `409 Conflict` とする。別の tenant には同じ `username` を登録できる。

サインアップは監査ログ（19 節）と、構造化ログ `user_registered`、`signup_completed` に記録し、拒否は `signup_rejected` に理由を付けて記録する。

### 4.2 ログアウト

ログアウトは OIDC RP-Initiated Logout 1.0 の end_session endpoint だけで提供する。IdP 独自のログアウト API は提供しない。endpoint の URL は Discovery の `end_session_endpoint` で公開し、RP はそこから取得する。

```http
GET /connect/logout?id_token_hint=...&post_logout_redirect_uri=...&state=...
POST /connect/logout
```

POST では同じパラメータを `application/x-www-form-urlencoded` の本文で送る。RP はブラウザをこの endpoint へ遷移させる。IdP のセッション cookie を送るため、fetch ではなくトップレベルの遷移で呼ぶ。

`id_token_hint` は必須とする。IdP が発行した認可の最新の ID Token と一致する値だけを受け付ける。Refresh で ID Token を再発行した後は、前の ID Token を受け付けない。期限切れの ID Token は受け付ける。`client_id` は省略でき、指定する場合は ID Token の発行先 client と一致させる。

`post_logout_redirect_uri` は、ID Token の発行先 client に登録した値と完全に一致する場合だけ受け付ける。client 設定の `post-logout-redirect-uris` で登録する。`state` を指定した場合は、リダイレクト先の query に `state` として付ける。

検証に成功すると、IdP は現在のセッションを破棄し、`302` で `post_logout_redirect_uri` へリダイレクトする。ログアウト後に IdP の画面は表示しない。セッションがない場合は、何も破棄せずにリダイレクトする。hint が現在のセッションに対応しない場合も、何も破棄せずにリダイレクトする。対応しないのは、セッションのユーザーが ID Token の認可のユーザーと異なる場合と、`sid` が現在のセッションと一致しない場合である。`post_logout_redirect_uri` を省略すると IdP の `/` へリダイレクトするため、RP は常に指定する。

hint が IdP の発行した最新の ID Token でない場合、未登録の `post_logout_redirect_uri`、必須パラメータの欠落は `400` とし、OAuth2 のエラーコード（`invalid_token` または `invalid_request`）だけを JSON で返す。このときはリダイレクトせず、セッションも破棄しない。

ログアウトで終了するのは IdP のセッションだけである。発行済みの Access Token と Refresh Token は失効しないため、失効には revocation endpoint を使う。

`openid` を含む認可要求で発行する ID Token には、認可したセッションの ID のハッシュを `sid` claim に入れる。Refresh で再発行した ID Token も同じ `sid` を引き継ぐ。現在のセッションで `openid` の認可をしていれば、end_session は hint の `sid` が現在のセッションと一致するかを確かめる。`/api/login` で再ログインするとセッション ID が変わるため、その後に認可を受けると、再ログインの前に発行した ID Token は現在のセッションと一致しない。この ID Token による end_session は、現在のセッションを破棄せずにリダイレクトする。

ログアウトの開始・完了・拒否は `logout_started`、`logout_completed`、`logout_rejected` の構造化ログに残す。hint が現在のセッションに対応せずセッションを破棄しなかった場合、`logout_completed` の `result` は `session_mismatch_not_ended` とする。

---

## 5. token 種別

### 5.1 tenant_access token

`tenant_access` token は、認証済みユーザーに対して発行される、特定 tenant 文脈を持つ JWT access token である。

用途:

```text
- tenant 文脈での API アクセス
- event_access token への Token Exchange の subject_token
```

例:

```json
{
  "iss": "https://auth.example.com",
  "sub": "71c68dc1-2c72-45ac-a191-1c47c1551011",
  "aud": "backend-api",
  "client_id": "client-123",
  "scope": "tenant.read tenant.write events.read events.manage events.operate events.report",
  "token_use": "tenant_access",
  "resource": "https://api.example.com/tenants/tenant-a",
  "tenant_id": "tenant-a",
  "iat": 1710000000,
  "nbf": 1710000000,
  "exp": 1710000900,
  "jti": "jti-tenant-001"
}
```

### 5.1.1 Refresh Token

`refresh_token` grant を登録した confidential client には、Authorization Code フローで Refresh Token も発行する。public client（`client-authentication-methods: none`）には、DPoP proof を提示した Authorization Code フローと Refresh Token フローに限り、同じ DPoP 鍵（`cnf.jkt`）に束縛した Refresh Token を発行する。public client が DPoP proof を提示しない Authorization Code フローでは従来どおり Bearer access token のみを発行し、Refresh Token は発行しない。OAuth2 と OIDC の両方を対象とし、更新時のブラウザセッションは不要とする。OIDC の場合は更新レスポンスに ID Token も含める。

更新には発行先 client の認証を必須とする。元の認可リクエストの tenant resource と audience を維持し、client policy、relation membership、要求 scope を再検証する。relation の参照には 10.6 のキャッシュ方針を適用する。scope 省略時は元の認可 scope、指定時は元の scope の部分集合のみ許可する。許可外 scope は `invalid_scope` とし、暗黙に縮小しない。

public client の Refresh では、`DPoP` ヘッダの proof を必須とし、access token の `cnf.jkt` と proof の JWK thumbprint が一致しなければ `invalid_dpop_proof` とする。欠落・不正な `cnf.jkt` の付与も `invalid_dpop_proof` とする。

開発用 client は Refresh Token の TTL を1時間、`reuse-refresh-tokens=false` とし、更新成功ごとに新しい Refresh Token を発行する。置き換え済み・期限切れ・未知の Refresh Token は `invalid_grant` とする。旧 token の再利用による token family 全体の失効は行わない（デバイス認可の再利用検知・一時失効は別項に従う）。

`offline_access` scope、およびログアウトに連動した Refresh Token の失効は現時点では提供しない。Refresh Token と access token の明示的な revocation は17節に従う。Token Exchange では Refresh Token を発行せず、event_access の再取得には有効な tenant_access を使う。

### 5.2 event_access token

`event_access` token は、`tenant_access` token から Token Exchange により発行されるか、承認済みの ESP カメラのデバイス認可から発行される、特定 event 文脈を持つ JWT access token である。ESP カメラ向けには `events.stream` だけを発行し、`edge_device_id` を持つ。

用途:

```text
- 特定 event 文脈での API アクセス
- ESP カメラの signaling への参加（events.stream）
```

例:

```json
{
  "iss": "https://auth.example.com",
  "sub": "71c68dc1-2c72-45ac-a191-1c47c1551011",
  "aud": "backend-api",
  "client_id": "client-123",
  "scope": "events.read events.manage events.operate events.report",
  "token_use": "event_access",
  "resource": "https://api.example.com/tenants/tenant-a/events/event-1",
  "tenant_id": "tenant-a",
  "event_id": "event-1",
  "iat": 1710000000,
  "nbf": 1710000000,
  "exp": 1710000600,
  "jti": "jti-event-001"
}
```

### 5.3 registration token

`registration` token は、仮テナントの所有権の取得（ClaimTenantOwnership）と招待の受諾（AcceptTenantInvitation）に使う、tenant の文脈を持たない JWT access token である。発行の条件は 11.3 に従う。

例:

```json
{
  "iss": "https://auth.example.com",
  "sub": "0b8e3f8c-6d0e-4a55-9b0c-3c1f7f6c2a11",
  "aud": "backend-api",
  "client_id": "client-123",
  "scope": "tenant.join",
  "token_use": "registration",
  "iat": 1710000000,
  "nbf": 1710000000,
  "exp": 1710000300,
  "jti": "jti-registration-001"
}
```

`tenant_id`、`event_id`、`resource` を持たない。Service Gateway は `tenant_id` を持つ registration を拒否するためである。このため registration は、発行時の認可要求の tenant にかかわらず、どの tenant の所有権の取得と招待の受諾にも使える。別の tenant で使うと、その tenant にログインできない `sub` の所属ができる（権限は増えない）。BFF は、認可、サインアップ、所有権の取得、招待の受諾を同じ tenant で行う。IdP と Service Gateway ではこれを強制できない。

Refresh Token は発行しない。registration は Token Exchange の subject token にできない（6 節）。

---

## 6. Token Exchange 遷移ルール

Authorization Server は以下の Token Exchange のみを許可する。

| 交換元 token_use | 発行先 token_use | 許可 |
|---|---|---|
| `tenant_access` | `event_access` | 許可 |

以下は禁止する。

| 交換元 token_use | 発行先 token_use |
|---|---|
| `tenant_access` | `tenant_access` |
| `event_access` | `tenant_access` |
| `event_access` | `event_access` |
| `registration` | すべて |

`login` token は本仕様では定義しない。

許可されない遷移が要求された場合、Authorization Server は `invalid_grant` を返す。

---

## 7. audience 仕様

`audience` は Resource Server の論理識別子である。

具体的な audience 名は本仕様では固定しない。

確定ルール:

```text
- Token Exchange Request では audience を必須とする
- audience は Authorization Server への登録制とする
- client ごとに allowed_audiences を持つ
- 1 access token は 1 audience のみを持つ
- 複数 audience を持つ access token は発行しない
```

要求された `audience` が client に許可されていない場合、Authorization Server は `invalid_target` を返す。

---

## 8. client 認可仕様

Authorization Server は `client_id` ごとに以下の設定を持つ。実行時の正本は JDBC に保存された RegisteredClient とし、独立した ClientPolicy テーブルは使用しない。

```text
client_id
client_type
allowed_grant_types
allowed_token_exchange_transitions
allowed_audiences
allowed_scopes
tenant_access_ttl_seconds
event_access_ttl_seconds
token_introspection_allowed
```

### 8.1 設定の保持と構成ファイル

`allowed_grant_types` と `allowed_scopes` は、それぞれ RegisteredClient の `authorizationGrantTypes` と `scopes` を正とする。

`client_type`、`allowed_audiences`、`allowed_token_exchange_transitions`、`token_introspection_allowed` は ClientSettings の `tolo-idp.*` 拡張設定に保存する。構成管理クライアントの `client_type` は認証方式から決める。`none` のみなら public、それ以外は confidential とし、`none` と他の認証方式の混在は拒否する。

`tenant_access_ttl_seconds` は TokenSettings の標準 `accessTokenTimeToLive`、`event_access_ttl_seconds` は `tolo-idp.event-access-ttl-seconds` に保存する。認可処理はこれらを型付きの ClientPolicy ビューで読み取る。拡張設定が不足・不正の場合は token 発行を拒否し、既定値で補わない。

構成管理では、Spring Boot 標準の登録設定と `tolo-idp.clients` を同じ登録キーで対応付ける。登録キーと `client-id` は別の値でもよい。

`token_introspection_allowed` は `tolo-idp.clients.<登録キー>.token-introspection-allowed` で指定し、未指定時は false とする。Service Gateway の client だけを true にする（13.1 節）。

```yaml
spring:
  security:
    oauth2:
      authorizationserver:
        client:
          web-app:
            registration:
              client-id: web-app-client
              client-secret: ${WEB_APP_CLIENT_SECRET}
              client-authentication-methods: [client_secret_basic]
              authorization-grant-types:
                - authorization_code
                - urn:ietf:params:oauth:grant-type:token-exchange
              redirect-uris: [https://app.example.com/callback]
              post-logout-redirect-uris: [https://app.example.com/auth/logged-out]
              scopes: [openid, tenant.read, events.read]
            require-proof-key: true

tolo-idp:
  clients:
    web-app:
      allowed-audiences: [backend-api]
      allowed-token-exchange-transitions: ["tenant_access:event_access"]
      tenant-access-ttl: 15m
      event-access-ttl: 10m
```

両設定の登録キーは完全に一致させる。`tolo-idp` 配下の未知の設定キーはバインド時に拒否し、誤記を既定値で補わない。独自設定の欠落・登録設定のないキー・空の audience・不正な TTL・未知 scope・未知の交換遷移・public client の Introspection 許可・認証方式の混在・JWT 以外の access token 形式を、DB 更新前に拒否する。TTL は正の整数秒とし、未指定時は tenant 15 分・event 10 分とする。tenant TTL は上記の独自構成を正とし、RegisteredClient の標準 access token TTL に反映する。

同期対象は完成した RegisteredClient 全体とし、標準項目と独自項目を同一トランザクションで保存する。構成管理外クライアントの設定は起動時に変更しない。

### 8.2 Token Exchange 許可条件

Authorization Server は Token Exchange Request に対して以下を検証する。

```text
- client が認証済みである
- client 種別と認証方式が一致している（public client は none、confidential client は none 以外）
- client に token-exchange grant が許可されている
- subject_token の発行先 client と要求 client が一致している
- requested audience が client.allowed_audiences に含まれる
- requested scope が client.allowed_scopes に含まれる
- requested token_use 遷移が client.allowed_token_exchange_transitions に含まれる
```

### 8.3 禁止事項

```text
- subject_token の発行先 client と異なる client からの Token Exchange
- 未登録 client からの Token Exchange
- allowed_audiences 外の audience 要求
- allowed_scopes 外の scope 要求
- 許可されていない token_use 遷移
```

---

## 9. role / scope 仕様

### 9.1 role

Authorization Server が scope 発行可否の判定に使う暫定 role:

```text
owner
admin
staff
```

`owner` / `staff` は relation service から取得する外部 role である。

`admin` は IdP 内部設定または将来の relation service で扱う可能性がある role である。relation service（tolo-tenant-management）では予約語で、現時点では付与できず、返却されない。

### 9.2 scope

業務スコープは以下の 8 種類とする。

| scope | 意味 | 主な RPC |
|---|---|---|
| `tenant.read` | テナントの参照と、自デバイスに限った書き込み | ListMemberships、RegisterDeviceToken / UnregisterDeviceToken |
| `tenant.write` | テナント構成の書き込み（管理系書き込みの 6 RPC） | ArchiveTenant、ChangeTenantContract、AddTenantMember、ChangeTenantRole、GrantEventRole、RevokeRole |
| `events.read` | イベントの参照 | ListEvents、GetGraph、GetEventOverview、FetchDeliveries、IssueFirestoreToken など |
| `events.manage` | 設計・構成の書き込み | CreateEvent、AssignEventType、TransitionEventStatus、UpdateObservationSettings、SaveGraph、PublishRevision、QR 設置箇所の追加・更新・削除、RegisterEdgeDevice / UnregisterEdgeDevice など |
| `events.operate` | 現場運用の書き込み（11 RPC） | OperateGate、ToggleDangerFlag、ReportCongestion、SendStaffMessage、DirectReassignment など |
| `events.report` | 計測報告と稼働通知 | ReportMeasurements、Heartbeat |
| `tenant.join` | 所有権の取得と招待の受諾専用。registration token にだけ付ける | ClaimTenantOwnership、AcceptTenantInvitation |
| `events.stream` | イベントの映像配信に必要な signaling への参加 | IssueFirestoreToken のみ（ESP カメラ） |

`events.stream` はロール→scope の対応に含めない。ESP カメラの client と、承認済みのデバイス認可にだけ発行する。

OIDC の `openid` / `profile` は業務スコープとは別に扱う。tenant_access では role 判定から除外するが、client の登録スコープによる制限は受ける（11.1）。

旧 `events.write` は廃止する。新しい発行要求では、登録設定に残っていても拒否する。新スコープへの暗黙の変換は行わない。

### 9.3 role → scope 対応表

| role | 許可 scope |
|---|---|
| `owner` | `tenant.read`, `tenant.write`, `events.read`, `events.manage`, `events.operate`, `events.report` |
| `admin` | `tenant.read`, `tenant.write`, `events.read`, `events.manage`, `events.operate`, `events.report` |
| `staff` | `tenant.read`, `events.read`, `events.manage`, `events.operate`, `events.report` |

`tenant.join` は role から導かない。発行条件は 11.3 に従う。

### 9.4 role の扱い

role は Authorization Server が scope 発行可否を判定するための内部情報である。

role は JWT claim には含めない。

relation service から取得した role は、JWT claim へ転記せず、scope 発行判定の入力としてのみ使う。

---

## 10. relation service 参照仕様

Authorization Server は tenant / event の所属関係、および subject user の role を relation service から取得する。

relation service は tolo-tenant-management が提供し、Authorization Server はその所属参照 HTTP API の契約に従う。開発環境とシナリオでは、同じ契約で応答する `tolo-relation-stub` を使う。

### 10.1 参照 API

Authorization Server は、resource から得た `tenantId` と subject user id を用いて、以下の API を参照する。

```http
GET /tenants/{tenantId}/users/{userId}/memberships
```

`userId` には user の `sub`（サロゲートキー）を渡す。ログイン時は認証済み user の `sub` を渡す。認可リクエスト、Authorization Code / Refresh Token の発行、Token Exchange では principal / `sub` から IdP のユーザーを参照し、そのユーザーの tenantId が対象 tenant と一致することを確認したうえで `sub` を渡す。未知・無効・別 tenant の subject は拒否する。username を Relation Service の userId として扱わない。registration の認可要求（11.3）では、ログイン、サインアップ、認可リクエスト、Authorization Code の発行のいずれでも参照しない。

### 10.2 response

relation service は以下の JSON を返す。

```json
{
  "memberships": [
    {
      "user_id": "71c68dc1-2c72-45ac-a191-1c47c1551011",
      "tenant_id": "tenant-a",
      "tenant_role": "owner",
      "event_roles": [
        { "event_id": "event-1", "role": "staff" }
      ]
    }
  ]
}
```

`memberships` の要素は 0 件または 1 件である。user が対象 tenant に role を持たない場合は空配列である。

`event_roles` は、対象 tenant 配下の event のうち、user が role を持つもののみを含む。該当 event がない場合は空配列である。

relation service が返す外部 role は以下のみとする。

```text
owner
staff
```

### 10.3 relation model 制約

relation service のモデル制約は以下とする。

```text
- 1 user は最大 1 tenant に所属する
- event は必ず 1 tenant に属する
- event role を持つ user は、その event の所属 tenant に tenant role を持つ
- tenant role と event role は独立している
```

例: tenant role が `staff` で event role が `owner` の user は成立する。

### 10.4 relation lookup の扱い

Authorization Server は relation service の結果を以下のように扱う。

```text
- memberships が空配列の場合、subject user は対象 tenant の member ではない
- memberships が 2 件以上の場合、または memberships[0].tenant_id / user_id が問い合わせた tenantId / userId と一致しない場合、不正 response とする
- resource の eventId が memberships[0].event_roles[].event_id に存在しない場合、subject user は対象 event にアクセスできない
- event_access token の scope 判定には、該当 event_roles[].role を使う
- tenant_access token の scope 判定には、memberships[0].tenant_role を使う
```

relation service が `404` を返した場合、対象 tenant は token 発行対象として扱わない。

relation service への通信失敗、timeout、不正 response、未知 role は、token 発行不可として扱う。

### 10.5 IdP 側の入口制約

relation service は ID 値を本仕様と異なる形式で扱う場合があるが、Authorization Server は本仕様の ID 形式制限を入口で必ず適用する。

Authorization Server は、ID 形式検証に失敗した値を relation service へ問い合わせてはならない。

### 10.6 relation lookup cache

Authorization Server は relation service の成功レスポンスを DB に短期間キャッシュする。

キャッシュキー:

```text
tenant_id
user_id
```

`user_id` は 10.1 で Relation Service に渡す user の `sub` である。

保存内容:

```text
- TenantMembership payload
- cached_at
- expires_at
```

`TenantMembership` は relation service の response を検証・正規化した IdP 内部の model であり、relation service の response をそのまま保存しない。relation service の契約が変わっても、保存形式は変わらない。

キャッシュ TTL は `tolo-idp.relation.cache.ttl` で設定し、デフォルトは 5 分とする。

キャッシュの扱い:

```text
- expires_at > now の成功レスポンスのみを hit とする
- miss または期限切れの場合は relation service に問い合わせる
- relation service の成功レスポンスのみを保存する
- 404、membership 不足、通信失敗、timeout、不正 response、未知 role はキャッシュしない
- Token Exchange では、hit したキャッシュの event_roles に resource の eventId がない場合も miss とし、relation service に 1 回だけ問い合わせる。その結果で判定し、キャッシュを更新する。再取得後もない場合は 10.4 に従い拒否する
- tenantId は ID 形式を検証し、検証失敗時は relation service へ問い合わせない
- tenantId / userId は trim、大文字小文字変換、Unicode 正規化を行わず、そのままキャッシュキーに使う
```

### 10.7 relation cache purge API

relation cache は内部 API でパージできる。

```http
DELETE /internal/relation-cache
```

すべての relation cache entry を削除し、`204 No Content` を返す。

```http
DELETE /internal/relation-cache/tenants/{tenantId}/users/{userId}
```

指定した `(tenantId, userId)` の relation cache entry のみを削除し、`204 No Content` を返す。`userId` は 10.1 と同じく user の `sub` である。

`tenantId` は ID 形式を検証する。`userId` は trim、大文字小文字変換、Unicode 正規化を行わず、path value をそのまま削除キーに使う。

この API は server 間通信用の内部 API であり、Spring Security X.509 client certificate authentication で保護する。

認可条件:

```text
- client certificate から抽出された subject/CN が `tolo-idp.relation.cache.admin-subjects` に含まれる
- 許可された subject には `ROLE_RELATION_CACHE_ADMIN` を付与する
- allow-list のデフォルトは空であり、未設定ではパージ API は許可されない
```

CSRF はこの内部 API では無効化する。

X.509 client certificate がない場合は `401 Unauthorized`、allow-list 外の subject/CN の場合は `403 Forbidden` とする。

### 10.8 registration の認可要求のトークン照会

registration の認可要求（11.3）では、Authorization Server は招待トークンまたは所有権取得トークンが `resource` の tenant で有効かを relation service に照会する。接続先は 10.1 と同じ relation service（`tolo-idp.relation.base-url`）とする。

```http
POST /tenants/{tenantId}/registration-grants/verify
Content-Type: application/json

{ "invitation_token": "<招待トークン>" }
```

本文は `{"invitation_token": "..."}` と `{"ownership_claim_token": "..."}` のどちらか1つとし、キーは認可要求のパラメータ名と同じにする。トークンは URL に載せない。relation service は有効かどうかだけを `200 {"valid": true}` または `200 {"valid": false}` で返し、無効の理由を区別しない。未知の tenant には `{"valid": false}` を返す。

Authorization Server は照会の結果を以下のように扱う。結果はキャッシュしない。

```text
- 200 で valid が true の場合、有効とする
- 200 で valid が false の場合、無効とする
- それ以外（200 以外の status、通信失敗、timeout、valid が真偽値でない本文）は照会の失敗とする
```

---

## 11. scope 発行ルール

Authorization Code フローの認可要求では、要求 scope のうち tenant role または client の登録 scope が許可しない scope を発行対象から外し、残りを発行する。client はユーザーの role を知る前に scope を要求する。また、client ごとの登録 scope は発行する scope の上限であり、要求を拒否する条件ではない。

それ以外では、要求された `scope` を暗黙に縮小して発行してはならない。対象は、未対応の scope、client の登録外の `openid`、`tenant.join` とほかの scope の併用、registration の認可要求、Refresh Token、Token Exchange である。Token Exchange で `scope` を省略した場合の既定値は 11.2 に従う。

これらに許可されない scope が含まれる場合、Authorization Server は `invalid_scope` を返す。ただし、Token Exchange の要求 scope が交換元 token の scope を超える場合は、既存の扱いに従い `invalid_grant` を返す。

### 11.1 tenant_access token 発行時

`tenant_access` token の認可要求では、以下を満たすことを要求する。満たさない場合は `invalid_scope` とする。

```text
requested_scope ⊆ supported_scopes
openid ∈ requested_scope ならば openid ∈ client.allowed_scopes
```

この 2 つと `tenant.join` の混在（11.3）は、ユーザーによらず判断できるので、login challenge を発行する前に検証する。満たさない要求は、ログイン画面へ送らずに client へ `invalid_scope` を返す。

発行する scope は以下とする。

```text
granted_scope = requested_scope ∩ (identity_scopes ∪ tenant_role.allowed_scopes) ∩ client.allowed_scopes
```

`identity_scopes` は `openid` / `profile` である。`client.allowed_scopes` は client の登録 scope である。例えば `staff` が `openid` と業務 scope 6 種を要求すると、`tenant.write` を除いた `openid tenant.read events.read events.manage events.operate events.report` を発行する。登録 scope が `openid tenant.read events.read events.operate` の client に対して同じ要求をすると、`owner` でも `staff` でも `openid tenant.read events.read events.operate` を発行する。

`openid` だけは登録外でも外さず `invalid_scope` とする。`openid` の有無は要求を OIDC 認証要求として検証するか（`nonce`、`prompt`、`max_age` など）と ID Token を発行するかを決めるため、外すと OIDC として検証した要求を OAuth 2.0 の認可として発行することになる。

要求 scope が空でなく `granted_scope` が空になる場合は `invalid_scope` とする。業務 scope がすべて外れても `openid` / `profile` が残る場合は、それだけを発行する。

認可コードには `granted_scope` を結び付け、token response の `scope` と JWT の `scope` claim は `granted_scope` と一致する。認可コードの交換と Refresh Token による更新では、その時点の tenant role と client の登録 scope で `granted_scope` を再検証し、許可外 scope があれば縮小せず `invalid_scope` とする。

`tenant_role` は relation service の `memberships[0].tenant_role` から取得する。`memberships` が空配列の場合、tenant_access token は発行しない。

`admin` を使う場合は、IdP 内部設定または将来の本番 relation service の role mapping により `tenant_role` へ割り当てる。relation service の response から `admin` を推定してはならない。

### 11.2 event_access token 発行時

`tenant.join` は発行しない。明示的な要求に含まれる場合は `invalid_scope` とする。

既存の共通 role / scope 判定を維持し、`tenant.read` / `tenant.write` も以下の条件を満たせば発行できる。`openid` / `profile` は event role の許可 scope に含まれず、発行しない。

Token Exchange の要求に `scope` がない場合、または空で指定した場合は、`event_role` から導いた許可 scope、`subject_token.scope`、`client.allowed_scopes` の積を発行する。これは要求がないときの既定値であり、要求した scope の暗黙の縮小ではない。積が空の場合は `invalid_scope` とする。

明示的に `scope` を要求した場合、Authorization Server は以下を満たす scope のみ発行する。

```text
requested_scope ⊆ client.allowed_scopes
requested_scope ⊆ subject_token.scope
requested_scope ⊆ event_role.allowed_scopes
```

`event_role` は relation service の `memberships[0].event_roles[].role` から取得する。

resource の `eventId` に一致する event が `event_roles` に存在しない場合、event_access token は発行しない。

`admin` を使う場合は、IdP 内部設定または将来の本番 relation service の role mapping により `event_role` へ割り当てる。relation service の response から `admin` を推定してはならない。

### 11.3 registration token 発行時

scope が `tenant.join` だけの認可要求には、tenant_access の代わりに registration token（5.3）を発行する。`tenant.join` と、`openid`、`profile`、業務 scope のいずれかとの併用は `invalid_scope` とする。このため registration の認可では ID Token を発行しない。

認可要求には、tenant_access と同じく対象 tenant の `resource` を1つ指定する。IdP はその tenant のユーザーとしてログインまたはサインアップ（4.1.5）させる。所属はまだないので、relation service に所属は問い合わせない。

認可要求は、`invitation_token`（招待の受諾）と `ownership_claim_token`（仮テナントの所有権取得）のちょうど1つを、空白だけでない1つの値で持つ。どちらもない要求、両方ある要求、値が重複・空・空白だけの要求は `invalid_request` とする。IdP は値を trim しない。

IdP は、login challenge を発行する前、またはログイン状態で認可を続ける前に、トークンが `resource` の tenant で有効かを relation service に照会する（10.8）。無効なら `access_denied`、照会に失敗したら `temporarily_unavailable` とし、challenge も認可コードも発行しない。下記の scope の検証は照会より先に行う。login challenge を認証した後に、保存した認可要求を再開するときは照会しない。challenge はトークンを検証した後にだけ発行するからである。

`invitation_token` と `ownership_claim_token` は、login challenge と組にして保存する認可要求にも、保存する認可（`oauth2_authorization`）の認可要求にも含めない。ログ、監査ログ、エラー本文、client へのリダイレクトにも値を出さない。tenant_access の認可要求ではこの2つを照会に使わないが、保存もしない。

以下を満たさない要求は、login challenge を発行する前に client へ `invalid_scope` を返す。

```text
requested_scope = {tenant.join}
tenant.join ∈ client.allowed_scopes
```

`tenant.join` を登録 scope に持つ client だけが registration を受け取れる。開発用 client では、Web の BFF にあたる `client-123` に登録する。

認可コードの交換では、ユーザーが認可要求の tenant に存在し有効であることを確かめ、次の claim で発行する。TTL は 5 分とし、client ごとには変えない。

```text
token_use=registration
scope=tenant.join
aud=client policy の audience（1つ）
sub, client_id, iat, nbf, exp, jti
tenant_id, event_id, resource は持たない
```

Refresh Token は発行しない。registration の認可を Refresh Token grant で更新する要求は `invalid_grant` とする。発行は監査ログ（19 節）に `requested_token_use=registration` で記録する。監査ログの `tenant_id` には認可要求の tenant を記録するが、token には載せない。

tenant_access と event_access の要求に `tenant.join` が含まれる場合は `invalid_scope` とする。

---

## 12. resource 仕様

### 12.1 採用方針

Token Exchange Request では、対象 event の指定に `resource` パラメータを使用する。

`x_tenant_id` / `x_event_id` は使用しない。

### 12.2 tenant resource

`tenant_access` token の resource は以下の形式とする。

```text
https://api.example.com/tenants/{tenantId}
```

### 12.3 event resource

`event_access` token を要求する場合、Token Exchange Request の `resource` は以下の形式とする。

```text
https://api.example.com/tenants/{tenantId}/events/{eventId}
```

### 12.4 resource 検証

Authorization Server は `resource` について以下を検証する。

```text
- 絶対 URI である
- scheme が https である
- host が許可済みである
- path が許可パターンに一致する
- tenantId / eventId が ID 形式に一致する
- relation service 上で tenant が token 発行対象として扱える
- relation service 上で event が tenant に属している
- relation service 上で subject user が対象 event にアクセス可能である
```

### 12.5 ID 形式

tenantId / eventId は以下の形式に限定する。

```text
^[A-Za-z0-9_-]{1,64}$
```

入力値は以下を行わない。

```text
- trim しない
- 大文字小文字変換しない
- Unicode 正規化しない
```

---

## 13. JWT 仕様

### 13.1 token 形式

Access Token はすべて JWT とする。

```text
- Opaque Token は使用しない
- Resource Server は JWT を自己検証できる
- Service Gateway 向けに Token Introspection を提供する
```

Token Introspection は RFC 7662 の `POST /oauth2/introspect` とする。

Introspection を利用できるのは Service Gateway だけとする。Introspection Request は client 認証を必須とし、認証した client が confidential client で、`token_introspection_allowed` が true の場合だけ受け付ける。

client 認証に失敗した場合は `401 Unauthorized` とする。認証に成功しても上記を満たさない client は、`400 Bad Request` と以下で拒否する。public client、許可のない confidential client、拡張設定が不足・不正な client がこれにあたる。Token Revocation の public client 拒否（17.1 節）と同じ error code を使う。

```json
{
  "error": "invalid_client"
}
```

存在しない token、失効済み token、期限切れ token、nbf より前の token は以下のように返す。

```json
{
  "active": false
}
```

active token の場合、Authorization Server は保存済み JWT claim を元に、少なくとも以下を返す。

```text
active
client_id
scope
aud
iss
sub
exp
iat
nbf
jti
token_use
resource
tenant_id または event_id
edge_device_id（ESP カメラ、およびカメラを指定した観測ページ・接続用 client の event_access）
```

registration token には `resource`、`tenant_id`、`event_id` がないので返さない。

Introspection Response とログに以下を含めてはならない。

```text
access token 本体
refresh token 本体
client secret
authorization code
password
```

### 13.2 共通必須 claim

```text
iss
sub
aud
client_id
scope
token_use
resource
iat
nbf
exp
jti
```

registration token は `resource` を持たない（5.3）。

### 13.3 tenant_access token 必須 claim

```text
tenant_id
```

### 13.4 event_access token 必須 claim

```text
tenant_id
event_id
```

デバイス認可から発行した ESP カメラの `event_access` は、さらに `edge_device_id` を必須とする。`sub` は承認したスタッフ、`scope` は `events.stream`、`client_id` は `esp-camera` とする。

観測ページ・接続用 client の Token Exchange で `edge_device_id` を指定した場合、発行する `event_access` に同名の claim を含める。省略した場合は claim を含めない。

### 13.5 JWT に含めない claim

以下の claim は JWT に含めない。

```text
role
tenant_role
event_role
```

---

## 14. Token Exchange Request

### 14.1 event_access token 発行

```http
POST /oauth2/token
Content-Type: application/x-www-form-urlencoded
Authorization: Basic base64(client_id:client_secret)

grant_type=urn:ietf:params:oauth:grant-type:token-exchange
&subject_token={tenant_access_token}
&subject_token_type=urn:ietf:params:oauth:token-type:access_token
&audience=backend-api
&resource=https://api.example.com/tenants/tenant-a/events/event-1
&scope=events.read events.manage events.operate events.report
```

観測ページ client（`tolo-idp.device-authorization.observation-page-client-id`、既定 `edge-page`）と接続用 client（`tolo-idp.device-authorization.connection-client-id`、既定 `observation-connection`）の Token Exchange では、対象カメラの `edge_device_id` パラメータを追加できる。`^[0-9a-f]{16}$` に一致する16桁の小文字 hex だけを受理し、入力値を変更せず `event_access` の `edge_device_id` claim に載せる。不正な値、またはほかの client がこのパラメータを送った場合は `invalid_request` とする。

Authorization Server は以下を確認する。

```text
- scope が空または省略された場合は、event role の許可 scope、subject_token.scope、client の登録 scope の積を発行し、積が空なら invalid_scope とする
- client が認証済みである
- client が Token Exchange を許可されている
- subject_token が有効である
- subject_token_type が access_token である
- subject_token.token_use == tenant_access
- requested audience が client に許可されている
- requested resource が event resource 形式である
- subject_token.tenant_id == resource の tenantId
- subject_token.sub から対象 tenant の user を参照し、relation service cache または relation service に (resource の tenantId, user の sub) を問い合わせる
- relation service の memberships が空配列ではない
- resource の eventId が relation service の memberships[0].event_roles[].event_id に存在する
- requested_scope が subject_token.scope を超えていない
- requested_scope が client / event_role に許可されている
- `edge_device_id` を送る場合は client が設定された観測ページ・接続用 client のいずれかで、値が `^[0-9a-f]{16}$` に一致する
```

---

## 15. event status の扱い

event status に基づく細かい業務判断は Authorization Server の責務ではない。

Authorization Server は、event_access token 発行時に、対象 event が token 発行対象として有効かのみ確認する。

Authorization Server が行ってよい確認:

```text
- relation service 上で event が存在する
- relation service 上で event が tenant に属している
- relation service 上で user が event にアクセス可能である
- event が token 発行自体に不適切な状態ではない
```

Resource Server 側で扱うべき判断:

```text
- draft / open / locked / closed などの業務状態に基づく操作可否
- write 操作が現在可能か
- 参加者追加可能期間か
- イベントが満員か
- その他業務ルール
```

---

## 16. role / permission 変更時の方針

JWT 内の `scope` は発行時点の認可スナップショットである。

Resource Server の主判定は `scope` とする。

role は主に Authorization Server が scope 発行時に使う内部情報である。

### 16.1 write 系 API

`tenant.write`、`events.manage`、`events.operate`、`events.report` を必要とする API、および `tenant.read` による自デバイスへの書き込み API では、Resource Server は DB 上の現在の membership / permission を確認し、token 内の scope が現在も許可可能であることを確認する。

### 16.2 read 系 API

read 系 API は短命 token を基本とする。

ただし、read 権限の即時剥奪が必要な API では、Resource Server は現在の membership / permission を確認する。

---

## 17. 失効方針

JWT のみを使用するため、失効は以下の方針とする。

```text
- access token は短命にする
- すべての JWT に jti を含める
- 強制失効が必要な場合は jti denylist を使う
- jti denylist への登録入口は RFC 7009 Token Revocation endpoint とする
- denylist の TTL は token の exp までとする
```

### 17.1 Token Revocation endpoint

```http
POST /oauth2/revoke
Authorization: Basic ...
Content-Type: application/x-www-form-urlencoded

token=...
token_type_hint=access_token
```

`token_type_hint` は未指定、`access_token`、`refresh_token` を受け付ける。未知の値は RFC 7009 に従って無視する。
hint は検索順の指定とし、指定種別で見つからない場合は、もう一方の対応済み種別も検索する。Authorization Code や ID Token は検索しない。

Revocation 対象は `tenant_access` / `event_access` の JWT access token、および保存済み Refresh Token とする。registration token は対象外とし、短い TTL で失効させる。現行実装では、保存済みの registration token の revocation 要求は `invalid_request` になる。

Authorization Server は以下を確認する。

```text
- client が認証済みである
- client が confidential client である
- 保存済み token の発行先 client と revocation 要求 client が一致する
- 対象 access token（Refresh Token の場合は同じ authorization の現在の access token）の JWT claim に jti / exp / token_use が存在する
```

有効な対象 token の revocation では、Authorization Server は token の `jti` を
`idp_jti_denylist` に登録し、`expires_at` には token の `exp` を設定する。
`exp` が現在時刻以前の場合は denylist へ登録しない。

Refresh Token の revocation では保存済み token を無効化し、その後の更新要求を `invalid_grant` とする。同じ authorization に保存された現在の access token も無効化し、有効期限内ならその `jti` を denylist に登録する。access token の revocation だけでは Refresh Token を無効化しない。

別の authorization に保存された event_access、更新前の古い access token、別ログインの token はこの連動失効の対象外とする。ローテーションで置き換え済みの Refresh Token は保存されていないため、未知 token と同じ扱いとし、現在の Refresh Token へ遡及しない。

更新前の古い access token を明示的に revocation した場合は、その JWT の `jti` を denylist に登録する。DB に token が見つからない場合も、JWT の署名、issuer、発行先 `client_id`、`token_use`、`jti`、有効期間を検証する。有効な `tenant_access` / `event_access` だけを対象とし、ID Token は対象にしない。現在の access token と Refresh Token は、この操作では失効させない。Resource Server は即時失効を必要とする場合に denylist を確認する。

Revocation は RFC 7009 に従い、以下は `200 OK` の空レスポンスとする。

```text
- revocation 成功
- 未知 token
- 期限切れ token
- 既に失効済みの token
```

別 client が発行した token の revocation、client 認証不正、public client からの
revocation は OAuth2 error とする。

Revocation endpoint は token 本体、client secret、authorization code、password を
レスポンスおよびログへ出力してはならない。

### 17.2 token TTL

現行実装のデフォルト TTL:

| token_use | TTL |
|---|---|
| `tenant_access` | 15分 |
| `event_access` | 10分 |
| `registration` | 5分 |
| ESP カメラの `event_access` | 10分。承認から7日を上限とする |
| ESP カメラの Refresh Token | 24時間。交換ごとに延長し、承認から7日を上限とする |

client policy の `tenant_access_ttl_seconds` / `event_access_ttl_seconds` により client ごとに設定する。`registration` は client によらず固定とする。デバイス認可の `event_access` と Refresh Token は、client の TTL と承認から7日の絶対期限の早い方で失効する。

---

## 18. エラー方針

外部レスポンスでは、tenant / event / membership の詳細を漏らさない。

### 18.1 Token Exchange が許可されない場合

```json
{
  "error": "invalid_grant",
  "error_description": "The token exchange request is not allowed"
}
```

以下は外部上は同じエラーにまとめる。

```text
tenant_not_found
event_not_found
event_not_in_tenant
user_not_tenant_member
user_not_event_member
relation_lookup_failed
relation_response_invalid
relation_role_unknown
invalid_token_use_transition
token_revoked
```

relation service の `404 tenant not found`、通信失敗、timeout、不正 response、未知 role、membership 不足は、外部レスポンスで詳細を区別しない。

現行実装では Spring Authorization Server の `OAuth2Error` として error code を返す。`error_description` の具体的な文言は固定しない。

### 18.2 scope が許可されない場合

```json
{
  "error": "invalid_scope",
  "error_description": "The requested scope is not allowed"
}
```

対象は 11 節で拒否すると定めた要求である。認可要求で tenant role または client の登録 scope を超える scope は発行対象から外すだけで、このエラーにしない。

### 18.3 audience / resource が許可されない場合

```json
{
  "error": "invalid_target",
  "error_description": "The requested target is not allowed"
}
```

### 18.4 リクエスト形式が不正な場合

```json
{
  "error": "invalid_request",
  "error_description": "The token exchange request is invalid"
}
```

---

## 19. 監査ログ仕様

Token Exchange と Token Revocation は認可境界であるため、成功・失敗の両方を必ず監査ログに記録する。

### 19.1 記録項目

```text
timestamp
event_type
request_id
client_id
subject
source_token_use
requested_token_use
requested_audience
requested_resource
requested_scope
issued_scope
tenant_id
event_id
edge_device_id
result
failure_reason
source_ip
user_agent
issued_jti
```

現行実装では Token Exchange の監査ログを DB の `idp_audit_log` と logger `audit.token` に記録する。
Token Revocation も同じ `idp_audit_log` と logger `audit.token` に記録する。
registration token の発行（RegistrationTokenIssued）も同じ `idp_audit_log` と logger `audit.token` に記録する。`requested_token_use` は `registration`、`tenant_id` は認可要求の tenant、`issued_jti` は発行した token の `jti` とする。
サインアップ（UserRegistered）の成功も同じ `idp_audit_log` と logger `audit.token` に記録する。`client_id` は認可要求の client、`subject` は作成したユーザーの `sub`、`tenant_id` は認可要求の tenant とし、`requested_token_use` は null とする。監査ログはユーザー作成と同じトランザクションで `idp_audit_log` に書き、書き込みに失敗したらサインアップ全体を取り消す。拒否したサインアップは `idp_audit_log` に記録せず、4.1.5 の構造化ログ `signup_rejected` に記録する。

`event_type` は記録の種類を表し、次のいずれかとする。

| `event_type` | 記録する操作 |
|---|---|
| `token_exchange` | Token Exchange |
| `token_revocation` | Token Revocation |
| `registration_token_issued` | registration token の発行 |
| `device_authorization_approved` | device authorization の承認 |
| `device_authorization_revoked` | device authorization の失効 |
| `user_registered` | サインアップ |
| `unknown` | `event_type` を書き込まない旧バージョンの記録と、移行時に種類を判別できなかった記録 |

Revocation の場合、`requested_token_use` は `revocation`、`issued_jti` は失効対象の
`jti` とする。Refresh Token の revocation では `source_token_use=refresh_token`、`issued_jti=null` とし、token 本体を含めない。

`request_id`、`source_ip`、`user_agent` は項目として保持するが、現行実装では request からの自動設定は行わない。

### 19.2 ログに出してはいけないもの

```text
access token 本体
refresh token 本体
client_secret
authorization code
password
招待トークン（invitation_token）
所有権取得トークン（ownership_claim_token）
```

### 19.3 result

```text
success
failure
```

### 19.4 failure_reason 例

```text
invalid_token_use_transition
client_not_allowed
audience_not_allowed
resource_invalid_format
resource_not_allowed
tenant_not_found
event_not_found
event_not_in_tenant
user_not_tenant_member
user_not_event_member
relation_lookup_failed
relation_response_invalid
relation_role_unknown
scope_not_allowed_for_client
scope_not_allowed_for_role
scope_not_allowed_for_token_use
scope_exceeds_subject_token
scope_default_empty
token_revoked
unsupported_token_type
token_invalid_claims
```

### 19.5 成功ログ例

```json
{
  "timestamp": "2026-05-20T10:00:00Z",
  "request_id": "req-abc",
  "client_id": "client-123",
  "subject": "71c68dc1-2c72-45ac-a191-1c47c1551011",
  "source_token_use": "tenant_access",
  "requested_token_use": "event_access",
  "requested_audience": "backend-api",
  "requested_resource": "https://api.example.com/tenants/tenant-a/events/event-1",
  "requested_scope": ["events.read", "events.manage", "events.operate", "events.report"],
  "issued_scope": ["events.read", "events.manage", "events.operate", "events.report"],
  "tenant_id": "tenant-a",
  "event_id": "event-1",
  "result": "success",
  "failure_reason": null,
  "source_ip": "203.0.113.10",
  "user_agent": "Mozilla/5.0 ...",
  "issued_jti": "jti-event-001"
}
```

`scope` を省略した Token Exchange の成功ログでは、`requested_scope` は空配列、`issued_scope` は event role の許可 scope、subject_token.scope、client の登録 scope の積になる。

### 19.6 失敗ログ例

```json
{
  "timestamp": "2026-05-20T10:00:00Z",
  "request_id": "req-def",
  "client_id": "client-123",
  "subject": "71c68dc1-2c72-45ac-a191-1c47c1551011",
  "source_token_use": "tenant_access",
  "requested_token_use": "event_access",
  "requested_audience": "backend-api",
  "requested_resource": "https://api.example.com/tenants/tenant-a/events/event-2",
  "requested_scope": ["events.manage"],
  "issued_scope": [],
  "tenant_id": "tenant-a",
  "event_id": "event-2",
  "result": "failure",
  "failure_reason": "user_not_event_member",
  "source_ip": "203.0.113.10",
  "user_agent": "Mozilla/5.0 ...",
  "issued_jti": null
}
```

---

## 20. 禁止事項

以下は禁止する。

```text
- login token を定義する
- tenant_access → tenant_access の Token Exchange
- event_access → tenant_access の Token Exchange
- event_access → event_access の Token Exchange
- tenant_id を scope に含める
- event_id を scope に含める
- x_tenant_id / x_event_id を使う
- role / tenant_role / event_role を JWT claim に入れる
- 認可要求の tenant role と client の登録 scope による絞り込み（11.1）以外で、scope を暗黙に縮小して発行する
- 複数 audience の access token を発行する
- Opaque Token を使う
- Opaque Token Introspection に依存する
- access token 本体をログに出す
- revocation 監査ログに token 本体を出す
- relation service の詳細な失敗理由を外部レスポンスに出す
- relation service の失敗レスポンスを cache hit として扱う
```

---

## 21. 未確定事項

以下は未確定とし、後続設計で決める。

```text
- 具体的な Resource Server 分割
- 具体的な audience 名
- API path の最終形
- Resource Server ごとの permission 再確認ポリシー
- 本番 relation service で `admin` role を扱うか
```

---

## 22. 現行実装の設定デフォルト

```text
tolo-idp.issuer=http://localhost:8080
tolo-idp.resource.allowed-hosts=api.example.com
tolo-idp.login.page-url=（必須。dev-jvm / dev-native / test は http://localhost:3000/login）
tolo-idp.login.error-page-url=（必須。dev-jvm / dev-native / test は http://localhost:3000/auth/error）
server.servlet.session.cookie.name=__Host-tolo_idp_session（dev-jvm / dev-native は tolo_idp_session）
server.servlet.session.cookie.secure=true（dev-jvm / dev-native は false）
server.servlet.session.cookie.same-site=lax
server.forward-headers-strategy=native
server.tomcat.remoteip.internal-proxies=（Spring Boot の既定値。プライベートアドレス帯）
tolo-idp.relation.base-url=http://localhost:8081
tolo-idp.relation.connect-timeout=2s
tolo-idp.relation.read-timeout=3s
tolo-idp.relation.cache.ttl=5m
tolo-idp.relation.cache.admin-subjects=[]
tolo-idp.seed.enabled=false
tolo-idp.seed.users-file=（seed を有効にするときは必須。dev-jvm / dev-native は classpath:seed/users.json）
tolo-idp.clients.client-123.tenant-access-ttl=15m
tolo-idp.clients.client-123.event-access-ttl=10m
```

RegisteredClient は `spring.security.oauth2.authorizationserver.client` から起動時に JDBC へ同期する。開発用 `client-123` は dev-jvm / dev-native / test のその構成で定義し、secret は `tolo-idp.seed.client-secret`（未設定時は `secret`）を使う。開発用 Service Gateway の `service-gateway` も dev-jvm / dev-native / test の構成で定義する。secret は環境変数 `TOLO_IDP_SERVICE_GATEWAY_CLIENT_SECRET`（未設定時は `gateway-secret`）を使う。`service-gateway` は Introspection だけを許可する。登録には grant が 1 つ以上必要なため、`refresh_token` だけを設定する。authorization code grant を持たないので、この client は Refresh Token を得られず、token を取得できない。本番では運用側が Service Gateway の client を構成する。構成から削除されたクライアントは、`configuration_managed` が真の行だけ削除する。

`client_secret_basic` / `client_secret_post` / `client_secret_jwt` のいずれかを使う構成管理クライアントは、空白のみではない client secret を必須とする。未設定・空文字・空白のみの場合、DB 更新前に同期を拒否し、起動を失敗させる。既存の secret を暗黙に保持したり、空文字を開発用の既定値へ置き換えたりしない。`none` や `private_key_jwt` など secret を使わない認証方式のみの場合は、secret の未設定を許可する。

同じ登録キーの `client-id` を変更した場合は、旧クライアントの削除と新クライアントの登録として扱う。削除予定の構成管理クライアントが使用する内部 ID は、旧データの削除後に再利用できる。構成管理外クライアント、または構成に残る別クライアントとの内部 ID 衝突は拒否する。

構成管理クライアントの削除時は、その内部 ID に紐付く保存済み authorization と consent も同一トランザクションで削除する。他のクライアントのデータは変更しない。削除された authorization の token を、Introspection を許可された別クライアントが Introspection した場合は `200 OK` と `{"active": false}` を返す。この削除による JWT の denylist 登録は行わず、Resource Server における自己検証時の失効方針は 17 節に従う。

seed data が有効な場合の開発用デフォルト:

```text
user=user-123
password=password
seed_users_file=classpath:seed/users.json
client_id=client-123
client_secret=secret
allowed_audience=backend-api
allowed_scopes=openid,profile,tenant.read,tenant.write,tenant.join,events.read,events.manage,events.operate,events.report
gateway_client_id=service-gateway
gateway_client_secret=gateway-secret
```

### 22.1 RegisteredClient 設定の集約

DB スキーマの V5 で `idp_client_policy` テーブルを削除する。旧データからの移行・旧設定の読み替え・旧テーブルへのフォールバックは行わない。構成管理クライアントは、8.1 の新しい設定を用意してから起動する。構成管理外クライアントは、登録時に標準設定と独自設定を備えた RegisteredClient として保存する。

### 22.2 スコープ再設計に伴う運用

`configuration_managed` が真の RegisteredClient は、起動時に標準の登録設定と `tolo-idp.clients` の独自設定へ合わせる。seed は `tolo-idp.seed.users-file` の開発用 user のみを作成し、RegisteredClient と ClientPolicy ビューを作成・更新しない。構成に無く、`configuration_managed` が偽の client は変更しない。

開発・本番ともに、構成管理外の既存 client に対するスコープの自動移行や、旧 scope の読み替えは行わない。運用側で以下を実施する。

1. Resource Server と client の要求 scope を新しいスコープ用途に合わせて更新する。
2. 対象 client の RegisteredClient の `scopes` を更新し、`events.write` を削除する。`events.manage` / `events.operate` / `events.report` は必要なものを明示的に登録する。`tenant.join` は registration を受け取る client（Web の BFF）にのみ登録する。廃止した `tenant.claim` は未対応の scope として `invalid_scope` になるので、登録と要求から削除する。
3. 新しい scope を要求して tenant_access token を再取得し、その scope の範囲内で event_access token を要求する。

既発行 JWT と保存済み authorization は変更・一括失効しない。旧 scope を新しい scope として解釈しない。交換元が旧 `events.write` のみを持つ場合、新イベントスコープへの交換は `invalid_grant` とする。交換要求自体に `events.write` が含まれる場合は `invalid_scope` とする。

### 22.3 seed ユーザー

seed data が有効な場合、IdP は `tolo-idp.seed.users-file` が指す JSON を起動時に読み、ユーザーを作成する。dev-jvm / dev-native は `classpath:seed/users.json` を指定する。それ以外のプロファイルに既定値はなく、seed を有効にして `users-file` を指定しない場合は起動に失敗する。`seed.enabled=false` の場合はファイルを読まない。

```json
{
  "users": [
    {
      "id": "71c68dc1-2c72-45ac-a191-1c47c1551011",
      "tenantId": "0123456789abcdef",
      "username": "user-123",
      "password": "password"
    }
  ]
}
```

- `users` は必須で、空配列を許可する。各要素の `id`、`tenantId`、`username`、`password` は必須とする。
- `id` は canonical UUID とする。`/api/signup` が発行する id は UUID v4 だが、seed は Relation Service の seed userId と対応させるため v4 以外の canonical UUID も受け付ける。
- `tenantId` は `^[A-Za-z0-9_-]{1,64}$`、`username` は空白と制御文字を含まない 1〜50 文字、`password` は 8 文字以上かつ UTF-8 で 72 バイト以下とする。
- ユーザーは `/api/signup` と同じ経路で作成し、パスワードは同じ PasswordEncoder でハッシュ化し、`ROLE_USER` と `enabled=true` を設定する。
- JSON の未知フィールド、`id` または `(tenantId, username)` の重複、不正な値は起動失敗にする。ファイルが存在しない、読めない、JSON が不正な場合も起動失敗にする。
- 既存ユーザーが `id`、パスワード、`enabled`、権限のすべてで JSON と一致する場合はスキップする。一致しない場合と、`id` が別ユーザーに使われている場合は起動失敗にする。
- JSON から削除されたユーザーは削除しない。
- seed の作成・スキップ・拒否は `seed_user_created`、`seed_user_skipped`、`seed_user_rejected` の構造化ログに記録し、パスワードは出力しない。ファイル全体の不正や重複は `seed_users_rejected` に理由を付けて記録する。

---

## 23. 最終設計まとめ

```text
scope:
  何ができるか

resource:
  どの event に対する token を要求するか

tenant_id claim:
  どの tenant に対して発行された token か

event_id claim:
  どの event に対して発行された token か

role:
  Authorization Server が scope 発行時に使う内部情報
  relation service から取得する role は JWT claim に入れない

relation service:
  tenant / event の所属関係と subject user の role を返す
  tolo-tenant-management の所属参照 HTTP API が提供する

Authorization Server:
  tenant_access token を発行する
  tenant_access token から event_access token を発行する

Resource Server:
  JWT claim, scope, resource, path, DB を使って最終認可する
```

---

## 20. ESP カメラのデバイス認可

### 20.1 client

| client | 種別 | 認証 | 許可 grant | scope 上限 | audience |
|---|---|---|---|---|---|
| `esp-camera` | public | `none` | Device Authorization Grant、Refresh Token | `events.stream` のみ | `backend-api` |
| `observation-connection` | confidential | `client_secret_basic` / `client_secret_post` | Authorization Code、Refresh Token、Token Exchange | `events.read`（ログイン用に `openid` / `profile`） | `backend-api` |
| `console-ui` | confidential | `client_secret_basic` / `client_secret_post` | Authorization Code、Refresh Token、Token Exchange | ロールに応じた scope | `backend-api` |

`esp-camera` は Token Exchange を使えない。`events.stream` は `esp-camera` と承認済みデバイス認可だけに発行し、ほかの client の scope 上限には加えない。

接続用 client は、自身の `tenant_access` から `events.read` の `event_access` へ交換する際に、対象カメラの `edge_device_id` を指定できる。指定時は同名の claim を発行し、Edge Bridge は接続対象カメラの ID と照合して最終認可に使う。カメラの指定は省略可能とし、既存の audience・resource・membership・scope 検証は指定の有無にかかわらず適用する。

### 20.2 標準エンドポイント

- `POST /oauth2/device_authorization` は `client_id=esp-camera` と `scope=events.stream` だけを受け付ける。`event_id` と `edge_device_id` を要求に含めた場合は `invalid_request` とする。
- 応答は `device_code`、`user_code`、`verification_uri`、`verification_uri_complete`、`expires_in`、`interval` を含む。
- `POST /oauth2/token` の `grant_type=urn:ietf:params:oauth:grant-type:device_code` は、承認前は `authorization_pending`、承認後は `event_access` と Refresh Token を返す。

### 20.3 BFF の承認・失効 API

BFF は IdP のログインセッションを持たず、`console-ui` の client 認証（HTTP Basic）で次の API を呼ぶ。client secret の有効期限が設定されている場合は現在時刻より後であることを要求する。承認するスタッフの識別は、本文の `sub` ではなく `X-Tolo-Staff-Token` の検証済み `tenant_access` から取る。

```http
POST /api/device-authorization/approve
Authorization: Basic base64(console-ui:client_secret)
X-Tolo-Staff-Token: {staff_tenant_access}
Content-Type: application/json

{"user_code":"ABCD-EFGH","event_id":"event-1","edge_device_id":"0123456789abcdef","reapproval":false}
```

```http
POST /api/device-authorization/revoke
Authorization: Basic base64(console-ui:client_secret)
X-Tolo-Staff-Token: {staff_tenant_access}
Content-Type: application/json

{"event_id":"event-1","edge_device_id":"0123456789abcdef","permanent":true}
```

失効 API は次のいずれかの認証経路を要求する。

- スタッフ操作: `tenant_id` を本文に含めず、`X-Tolo-Staff-Token` と対象イベントの現在の所属権限を検証する。対象テナントはスタッフ JWT から取得する。
- イベントライフサイクル処理: 本文に `tenant_id` を指定し、スタッフヘッダーは送らない。認証済み BFF の RegisteredClient の ClientSettings にある `tolo-idp.device-lifecycle-resources`（文字列の配列）に、対象の canonical resource `https://{allowed-host}/tenants/{tenant_id}/events/{event_id}` が完全一致で登録されていることを要求する。ワイルドカードやテナント全体の権限は認めない。この経路は `permanent=true` のみ許可し、イベント所属の削除後も冪等に失効できる。未登録・異なるテナント・異なるイベントは `403` とする。

ライフサイクル処理の例:

```http
POST /api/device-authorization/revoke
Authorization: Basic base64(console-ui:client_secret)
Content-Type: application/json

{"tenant_id":"tenant-a","event_id":"event-1","edge_device_id":"0123456789abcdef","permanent":true}
```

サービス権限は管理者が RegisteredClient に設定する。BFF 認証だけでは失効を許可しない。構成管理対象の client は起動時の同期で設定が置き換わるため、同期後にもサービス権限の登録が必要となる。

`reapproval` は省略可で既定 `false` とする。`true` は、一時失効した端末をスタッフが明示的に再承認する意思を表す。`permanent` は省略可で既定 `true` とする。旧 BFF が省略しても失効が暗黙に解除されないよう、安全側に倒す。

失効には二種類ある。

- 永久失効（`permanent=true`）: 端末の登録解除、イベントの終了・アーカイブで使う。`edge_device_id` は再利用されないため、以後の承認は `reapproval` に関係なく拒否する
- 一時失効（`permanent=false`）: 管理 UI からの停止、Refresh Token の再利用検出、Refresh 状態の永続化失敗で使う。Refresh は拒否し、`reapproval=true` を付けた明示的な承認だけが失効を解除して新しいデバイス認可を作れる
- 永久失効は sticky とし、後から一時失効を記録しても永久失効へ格下げしない

承認時は次を検証する。

```text
- BFF の client 認証
- スタッフの tenant_access の署名、issuer、期限、audience、token_use、tenant_id、空でない jti、および jti denylist に登録されていないこと（スタッフ操作の失効でも同様）
- スタッフの tenant_access に `events.manage` が含まれ、対象イベントの現在のイベントロールにも `events.manage` が許可されること（スタッフ操作の失効でも同様）。不足時は `403` とする
- スタッフの tenant 内の user と対象イベントのイベントロール
- user_code が pending で未使用・未期限切れであること
- client が esp-camera、要求 scope が events.stream だけであること
- event_id / edge_device_id の形式
- edge_device_id が永久失効していないこと
- 一時失効している場合は reapproval=true であること
```

承認すると、IdP は承認したスタッフの `sub`、`tenant_id`、`event_id`、`edge_device_id`、承認日時、承認から7日の絶対期限をデバイス認可として保存し、SAS の device authorization を承認済みにする。承認、失効、初回 Device Code 交換、Refresh は `(tenant_id, event_id, edge_device_id)` 単位のロック（`idp_device_grant_lock` の行ロック）で直列化し、ロック取得後にデバイス認可、認可状態、失効状態を読み直す。一時失効の解除、既存認可の置換、失効マーカーの検索・登録も同じテナント・イベントの範囲で行う。初回交換ではロック取得後にコードとデバイス認可を再読込し、コード消費、SAS の token 発行・保存、初回 Refresh Token 履歴保存を同一トランザクションにまとめる。履歴保存に失敗した場合はコード消費を含めてロールバックし、token を返さない。

失効は冪等とする。永久失効済みの `edge_device_id` への新しい承認と、永久・一時を問わず失効中のデバイス認可の Refresh は `invalid_grant` または承認拒否とする。

管理 UI はカメラの状態に合わせて操作を出し分けるために、次の API でデバイス認可の状態を照会する。

```http
POST /api/device-authorization/status
Authorization: Basic base64(console-ui:client_secret)
X-Tolo-Staff-Token: {staff_tenant_access}
Content-Type: application/json

{"event_id":"event-1","edge_device_ids":["0123456789abcdef","fedcba9876543210"]}
```

```json
{"devices":[{"edge_device_id":"0123456789abcdef","state":"active"},{"edge_device_id":"fedcba9876543210","state":"suspended"}]}
```

照会でも、承認と同じく BFF の client 認証、スタッフの `tenant_access`、対象イベントのイベントロールに `events.manage` が許可されることを要求する。対象テナントはスタッフ JWT から取得し、ほかのテナントのデバイス認可と失効マーカーは読まない。

`edge_device_ids` は 1 件以上 100 件以下とし、各値は `edge_device_id` の形式を満たす必要がある。満たさない場合は `400` とする。応答は重複を除いた要求の順に、`edge_device_id` ごとの `state` を返す。`state` は次の表の上の行から順に判定する。

| state | 条件 |
|---|---|
| `revoked` | 永久失効のマーカーがある |
| `suspended` | 一時失効のマーカーがある |
| `active` | 失効マーカーがなく、未失効で絶対期限前のデバイス認可がある |
| `expired` | 失効マーカーがなく、デバイス認可はあるが、どれも失効済みか絶対期限切れである |
| `unapproved` | 失効マーカーもデバイス認可もない |

`active` はデバイス認可が有効であることだけを示す。カメラが接続しているかどうかと、承認したスタッフのイベントロールが今も有効かどうかは示さない。一時失効の理由（管理 UI からの停止か、Refresh Token の再利用検出か）も返さない。照会はロックを取らず、読んだ時点の状態を返す。

### 20.4 トークンと Rotation

デバイス認可から発行する `event_access` は、`sub` を承認したスタッフ、`client_id` を `esp-camera`、`scope` を `events.stream`、`token_use` を `event_access` とし、`tenant_id`、`event_id`、`edge_device_id`、対象イベントの canonical URI の `resource` を持つ。初回・Refresh の両方で現在の RegisteredClient の scope 上限を検証し、`events.stream` が許可されなくなった場合は `invalid_scope` とする。標準 Refresh でも現在の client の scope 上限を再検証する。

```text
AT.exp = min(now + 10m, grant.approved_at + 7d)
RT.exp = min(now + 24h, grant.approved_at + 7d)
```

Refresh Token は使うたびにローテーションし、古い token は使えなくする。IdP は提示された Refresh Token を条件付き UPDATE で一度だけ消費し、更新行数が 0 なら再利用とみなしてデバイス認可を一時失効させる。古い token の消費、認可の更新、新しい token の履歴追加は同じトランザクションで行い、途中で保存に失敗した場合はロールバックしたうえでデバイス認可を一時失効させ、古い token を使い続けられないようにする。

置き換え済みの Refresh Token を再び提示した場合は、そのデバイス認可を一時失効させる。Refresh のたびに、承認したスタッフのイベントロール、scope、デバイス認可の有効性を再確認する。7日の絶対期限を超えた Refresh は `invalid_grant` とする。

### 20.5 テナント境界のスキーマ移行

V9 は失効マーカーと端末ロックの主キーを `(tenant_id, event_id, edge_device_id)` に変更する。既存失効マーカーは保存済みデバイス認可が持つ tenant_id へ移す。旧マーカーに対応する認可が複数テナントにある場合は、既存の失効を弱めないよう、それぞれへコピーする。対応する認可がなくテナントを特定できないマーカーがある場合は、黙って削除せず移行を失敗させる。運用側で対象テナントを特定し、旧データの対応付けを解決してから再実行する。H2 で移行に失敗した場合は、残った `idp_device_revocation_migration_guard` の削除と Flyway repair も行う。移行中はアプリケーションを停止し、端末ロック行は再作成する。
