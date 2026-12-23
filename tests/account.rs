//! `/api/v1/account/*` over HTTP: password change, two-step sign-in and
//! devices. Runs on SQLite, and on PostgreSQL when `ORIEL_TEST_POSTGRES_URL` is set.

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http_body_util::BodyExt;
use oriel_crypto::{
    AccountWrap, ClientLoginComplete, ClientLoginStarted, ClientRegistrationStarted,
    ED25519_PUBLIC_KEY_LEN, HybridLoginConfirmed, HybridLoginResponse, HybridRegistrationResponse,
    KdfParams, MIN_KDF_MEMORY_KIB, MIN_KDF_PARALLELISM, MLDSA65_PUBLIC_KEY_LEN, MasterPassword,
    OpaqueServerSetup, UserKey, XWING_PUBLIC_KEY_LEN,
};
use oriel_server::{
    app::{AppState, build_router},
    auth::{
        mfa::{compute_totp_code, format_totp_code},
        opaque::AuthRouterState,
        repo::{AuthSessionRepository, PostgresAuthSessionRepo, SqliteAuthSessionRepo},
        tokens::Ed25519TokenAuthority,
        totp::{MfaKey, decode_secret},
    },
    config::Config,
    db::{PostgresRepo, SqliteRepo, VaultRepository, connect_postgres, connect_sqlite},
    rate_limit::{AuthRateLimiter, RateLimitPolicy},
    sends::{PostgresSendRepo, SendRepository, SqliteSendRepo},
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;
use uuid::Uuid;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

const PASSWORD: &str = "correct horse battery";
const NEW_PASSWORD: &str = "seven quiet otters";

struct Server {
    router: Router,
    vault: Arc<dyn VaultRepository>,
    hub: oriel_server::ws::SyncHub,
    email: String,
    _dir: TempDir,
}

struct Session {
    device: Uuid,
    access: String,
    refresh: String,
    user_key: UserKey,
}

struct Backend {
    vault: Arc<dyn VaultRepository>,
    sessions: Arc<dyn AuthSessionRepository>,
    sends: Arc<dyn SendRepository>,
}

/// The same server on every database at hand, each with its own new account.
async fn servers() -> TestResult<Vec<Server>> {
    let mut servers = vec![server(None, |auth| auth, 1_000).await?];
    if let Ok(url) = std::env::var("ORIEL_TEST_POSTGRES_URL")
        && !url.trim().is_empty()
    {
        servers.push(server(Some(&url), |auth| auth, 1_000).await?);
    }
    for server in &servers {
        server.register(&server.email, PASSWORD).await?;
    }
    Ok(servers)
}

async fn server(
    postgres: Option<&str>,
    adjust: impl Fn(AuthRouterState) -> AuthRouterState,
    max_requests: usize,
) -> TestResult<Server> {
    let dir = TempDir::new()?;
    let backend = if let Some(url) = postgres {
        let pool = connect_postgres(url).await?;
        Backend {
            vault: Arc::new(PostgresRepo::new(pool.clone())),
            sessions: Arc::new(PostgresAuthSessionRepo::new(pool.clone())),
            sends: Arc::new(PostgresSendRepo::new(pool)),
        }
    } else {
        let url = format!("sqlite://{}", dir.path().join("pk.db").display());
        let pool = connect_sqlite(&url).await?;
        Backend {
            vault: Arc::new(SqliteRepo::new(pool.clone())),
            sessions: Arc::new(SqliteAuthSessionRepo::new(pool.clone())),
            sends: Arc::new(SqliteSendRepo::new(pool)),
        }
    };
    let policy = RateLimitPolicy {
        max_requests,
        ..RateLimitPolicy::default()
    };
    let vars = BTreeMap::from([(
        "ORIEL_DATA_DIR".to_owned(),
        dir.path().display().to_string(),
    )]);
    let state = AppState::new(Config::from_map(&vars)?)
        .with_repositories(Arc::clone(&backend.vault), backend.sends);
    let hub = state.sync_hub.clone();
    let auth = AuthRouterState::new(
        Arc::new(OpaqueServerSetup::generate()?),
        Arc::clone(&backend.vault),
        backend.sessions,
        Ed25519TokenAuthority::generate(Duration::from_secs(900))?,
        hub.clone(),
        AuthRateLimiter::new(policy, policy),
        Vec::new(),
    )
    .with_mfa_key(MfaKey::from_bytes([7; 32]));
    Ok(Server {
        router: build_router(state.with_auth_router(adjust(auth))),
        vault: backend.vault,
        hub,
        email: format!("{}@example.test", Uuid::new_v4()),
        _dir: dir,
    })
}

fn kdf() -> TestResult<KdfParams> {
    Ok(KdfParams::new(MIN_KDF_MEMORY_KIB, 4, MIN_KDF_PARALLELISM)?)
}

fn text(value: &Value, key: &str) -> TestResult<String> {
    Ok(value[key]
        .as_str()
        .ok_or_else(|| format!("no {key} in {value}"))?
        .to_owned())
}

fn bytes(value: &Value, key: &str) -> TestResult<Vec<u8>> {
    Ok(STANDARD.decode(text(value, key)?)?)
}

/// The app's code for now, or for `steps` later.
fn code(secret: &str, steps: u64) -> TestResult<String> {
    let secret = decode_secret(secret).ok_or("secret")?;
    let step = u64::try_from(chrono::Utc::now().timestamp())? / 30 + steps;
    Ok(String::from_utf8(
        format_totp_code(compute_totp_code(&secret, step)?).to_vec(),
    )?)
}

fn reason(answer: &(StatusCode, Value)) -> &str {
    answer.1["error"]["details"]["reason"]
        .as_str()
        .unwrap_or_default()
}

impl Server {
    async fn call(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> TestResult<(StatusCode, Value)> {
        let mut request = Request::builder().method(method).uri(path);
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let body = match body {
            Some(body) => {
                request = request.header(header::CONTENT_TYPE, "application/json");
                Body::from(body.to_string())
            }
            None => Body::empty(),
        };
        let response = self.router.clone().oneshot(request.body(body)?).await?;
        let status = response.status();
        let bytes = response.into_body().collect().await?.to_bytes();
        Ok((status, serde_json::from_slice(&bytes)?))
    }

    async fn post(
        &self,
        path: &str,
        token: Option<&str>,
        body: Value,
    ) -> TestResult<(StatusCode, Value)> {
        self.call(Method::POST, path, token, Some(body)).await
    }

    async fn ok(&self, path: &str, token: Option<&str>, body: Value) -> TestResult<Value> {
        let (status, answer) = self.post(path, token, body).await?;
        if !status.is_success() {
            return Err(format!("{path}: {status} {answer}").into());
        }
        Ok(answer)
    }

    async fn register(&self, email: &str, password: &str) -> TestResult {
        let password = MasterPassword::new(password)?;
        let (client, start) = ClientRegistrationStarted::start(email, &password, kdf()?)?;
        let answer = self
            .ok(
                "/api/v1/auth/register/start",
                None,
                json!({ "email": email, "message": STANDARD.encode(start.to_bytes()) }),
            )
            .await?;
        let response = HybridRegistrationResponse::from_bytes(&bytes(&answer, "message")?)?;
        let done = client.finish(&password, &response)?;
        let wrap = AccountWrap::seal(done.export_key(), email, &UserKey::random()?)?;
        self.ok(
            "/api/v1/auth/register/finish",
            None,
            json!({
                "email": email,
                "message": STANDARD.encode(done.finish_message().to_bytes().expose()),
                "account_wrap": STANDARD.encode(wrap.to_bytes()),
                "public_xwing": STANDARD.encode(vec![1u8; XWING_PUBLIC_KEY_LEN]),
                "public_ed25519": STANDARD.encode(vec![2u8; ED25519_PUBLIC_KEY_LEN]),
                "public_mldsa65": STANDARD.encode(vec![3u8; MLDSA65_PUBLIC_KEY_LEN]),
                "wrapped_keypair": STANDARD.encode(b"sealed key pair"),
            }),
        )
        .await?;
        Ok(())
    }

    /// Runs a handshake up to the server's answer to the second message.
    async fn handshake(
        &self,
        paths: [&str; 2],
        token: Option<&str>,
        password: &str,
        device: Uuid,
    ) -> TestResult<Option<((StatusCode, Value), ClientLoginComplete)>> {
        let password = MasterPassword::new(password)?;
        let (client, start) = ClientLoginStarted::start(&self.email, &password, kdf()?)?;
        let answer = self
            .ok(
                paths[0],
                token,
                json!({
                    "email": self.email,
                    "device_id": device,
                    "device_name": "Laptop",
                    "device_platform": "linux",
                    "message": STANDARD.encode(start.to_bytes()),
                }),
            )
            .await?;
        let response = HybridLoginResponse::from_bytes(&bytes(&answer, "message")?)?;
        let Ok((client, finish)) = client.finish(&password, &response) else {
            return Ok(None);
        };
        let (status, answer) = self
            .post(
                paths[1],
                token,
                json!({
                    "login_id": answer["login_id"],
                    "message": STANDARD.encode(finish.to_bytes()),
                }),
            )
            .await?;
        if !status.is_success() {
            return Ok(None);
        }
        let confirmed = HybridLoginConfirmed::from_bytes(&bytes(&answer, "confirmed_message")?)?;
        let done = client.confirm(&confirmed)?;
        Ok(Some(((status, answer), done)))
    }

    async fn login_answer(
        &self,
        password: &str,
        device: Uuid,
    ) -> TestResult<Option<((StatusCode, Value), ClientLoginComplete)>> {
        let paths = ["/api/v1/auth/login/start", "/api/v1/auth/login/finish"];
        self.handshake(paths, None, password, device).await
    }

    async fn sign_in(&self, password: &str) -> TestResult<Session> {
        let device = Uuid::new_v4();
        let ((_, answer), done) = self
            .login_answer(password, device)
            .await?
            .ok_or("wrong password")?;
        let wrap = AccountWrap::from_bytes(&bytes(&answer, "account_wrap")?)?;
        Ok(Session {
            device,
            access: text(&answer, "access_token")?,
            refresh: text(&answer, "refresh_token")?,
            user_key: wrap.open(done.export_key(), &self.email)?,
        })
    }

    async fn proof(&self, session: &Session, password: &str) -> TestResult<Option<String>> {
        let paths = [
            "/api/v1/account/reauth/start",
            "/api/v1/account/reauth/finish",
        ];
        self.handshake(paths, Some(&session.access), password, session.device)
            .await?
            .map(|((_, answer), _)| text(&answer, "proof"))
            .transpose()
    }

    async fn change_password(
        &self,
        session: &Session,
        proof: &str,
        password: &str,
    ) -> TestResult<(StatusCode, Value)> {
        let body = self.prepare_change(session, proof, password).await?;
        self.finish_change(session, body).await
    }

    /// Everything up to the request that makes the change, and its body.
    async fn prepare_change(
        &self,
        session: &Session,
        proof: &str,
        password: &str,
    ) -> TestResult<Value> {
        let password = MasterPassword::new(password)?;
        let (client, start) = ClientRegistrationStarted::start(&self.email, &password, kdf()?)?;
        let token = Some(session.access.as_str());
        let answer = self
            .ok(
                "/api/v1/account/password/start",
                token,
                json!({ "message": STANDARD.encode(start.to_bytes()) }),
            )
            .await?;
        let response = HybridRegistrationResponse::from_bytes(&bytes(&answer, "message")?)?;
        let done = client.finish(&password, &response)?;
        let wrap = AccountWrap::seal(done.export_key(), &self.email, &session.user_key)?;
        Ok(json!({
            "proof": proof,
            "message": STANDARD.encode(done.finish_message().to_bytes().expose()),
            "account_wrap": STANDARD.encode(wrap.to_bytes()),
        }))
    }

    async fn finish_change(
        &self,
        session: &Session,
        body: Value,
    ) -> TestResult<(StatusCode, Value)> {
        let token = Some(session.access.as_str());
        self.post("/api/v1/account/password/finish", token, body)
            .await
    }

    async fn sync(&self, token: &str) -> TestResult<StatusCode> {
        let answer = self
            .call(Method::GET, "/api/v1/sync?since=0", Some(token), None)
            .await?;
        Ok(answer.0)
    }

    async fn account(&self, token: &str) -> TestResult<Value> {
        let answer = self
            .call(Method::GET, "/api/v1/account", Some(token), None)
            .await?;
        assert_eq!(answer.0, StatusCode::OK);
        Ok(answer.1)
    }

    async fn refresh(&self, token: &str) -> TestResult<(StatusCode, Value)> {
        self.post(
            "/api/v1/auth/token/refresh",
            None,
            json!({ "refresh_token": token }),
        )
        .await
    }

    async fn devices(&self, token: &str) -> TestResult<Vec<Value>> {
        let (status, answer) = self
            .call(Method::GET, "/api/v1/account/devices", Some(token), None)
            .await?;
        assert_eq!(status, StatusCode::OK);
        Ok(answer["devices"].as_array().ok_or("devices")?.clone())
    }

    async fn audited(&self, session: &Session) -> TestResult<Vec<String>> {
        let user = self
            .vault
            .get_user_by_email(&self.email)
            .await?
            .ok_or("user")?;
        let events = self.vault.list_audit_events(user.id, 0, 50).await?;
        let principal = format!("device:{}", session.device);
        assert!(
            events
                .iter()
                .all(|event| event.principal_id.as_deref() == Some(principal.as_str()))
        );
        Ok(events.into_iter().map(|event| event.operation).collect())
    }
}

#[tokio::test]
async fn a_new_password_replaces_the_old_one_everywhere() -> TestResult {
    for server in servers().await? {
        let here = server.sign_in(PASSWORD).await?;
        let other = server.sign_in(PASSWORD).await?;
        let user = server
            .vault
            .get_user_by_email(&server.email)
            .await?
            .ok_or("user")?;
        let tickets = server.hub.tickets();
        let ticket = tickets.issue(user.id, other.device, Duration::from_secs(30))?;
        // A sign-in that began before the change.
        let password = MasterPassword::new(PASSWORD)?;
        let (late, start) = ClientLoginStarted::start(&server.email, &password, kdf()?)?;
        let late_start = server
            .ok(
                "/api/v1/auth/login/start",
                None,
                json!({
                    "email": server.email, "device_id": Uuid::new_v4(),
                    "device_name": "Late", "device_platform": "linux",
                    "message": STANDARD.encode(start.to_bytes()),
                }),
            )
            .await?;

        assert!(server.proof(&here, "not the password").await?.is_none());
        let proof = server.proof(&here, PASSWORD).await?.ok_or("proof")?;

        // A proof counts for the device that earned it, and nothing else does.
        let stolen = server.change_password(&other, &proof, "stolen").await?;
        assert_eq!(stolen.0, StatusCode::FORBIDDEN);
        assert_eq!(reason(&stolen), "proof_expired");
        let forged = server
            .change_password(&here, &here.access, "forged")
            .await?;
        assert_eq!(reason(&forged), "proof_expired");
        assert_eq!(server.sync(&proof).await?, StatusCode::UNAUTHORIZED);

        let (status, tokens) = server.change_password(&here, &proof, NEW_PASSWORD).await?;
        assert_eq!(status, StatusCode::OK);

        // This device goes on with its new tokens only.
        let access = text(&tokens, "access_token")?;
        assert_eq!(server.sync(&access).await?, StatusCode::OK);
        assert_eq!(server.sync(&here.access).await?, StatusCode::UNAUTHORIZED);
        let refreshed = server.refresh(&text(&tokens, "refresh_token")?).await?;
        assert_eq!(refreshed.0, StatusCode::OK);

        // The other one is out at once.
        assert_eq!(server.sync(&other.access).await?, StatusCode::UNAUTHORIZED);
        let refused = server.refresh(&other.refresh).await?;
        assert_eq!(refused.0, StatusCode::UNAUTHORIZED);
        assert_eq!(reason(&refused), "device_revoked");
        assert!(server.hub.tickets().consume(&ticket).is_none());
        assert_eq!(server.devices(&access).await?.len(), 1);

        let response = HybridLoginResponse::from_bytes(&bytes(&late_start, "message")?)?;
        let (_, finish) = late.finish(&password, &response)?;
        let late = server
            .post(
                "/api/v1/auth/login/finish",
                None,
                json!({
                    "login_id": late_start["login_id"],
                    "message": STANDARD.encode(finish.to_bytes()),
                }),
            )
            .await?;
        assert_eq!(late.0, StatusCode::UNAUTHORIZED);

        // Only the new password signs in, and it opens the same vault.
        assert!(
            server
                .login_answer(PASSWORD, Uuid::new_v4())
                .await?
                .is_none()
        );
        let again = server.sign_in(NEW_PASSWORD).await?;
        assert!(again.user_key == here.user_key);
        assert_eq!(server.audited(&here).await?, ["account.password_changed"]);
    }
    Ok(())
}

#[tokio::test]
async fn two_step_sign_in_from_on_to_off() -> TestResult {
    for server in servers().await? {
        let session = server.sign_in(PASSWORD).await?;
        let token = Some(session.access.as_str());
        let account = server.account(&session.access).await?;
        assert_eq!(account["email"], json!(server.email));
        assert_eq!(account["two_step"], Value::Null);
        assert_eq!(bytes(&account, "wrapped_keypair")?, b"sealed key pair");
        assert_eq!(bytes(&account, "kdf_params")?, kdf()?.to_bytes());

        let setup = "/api/v1/account/mfa/totp/setup";
        let refused = server.post(setup, token, json!({ "proof": "" })).await?;
        assert_eq!(reason(&refused), "proof_expired");
        let proof = server.proof(&session, PASSWORD).await?.ok_or("proof")?;
        let offer = server.ok(setup, token, json!({ "proof": proof })).await?;
        let secret = text(&offer, "secret")?;
        assert!(text(&offer, "uri")?.contains(&secret));

        let enable = "/api/v1/account/mfa/totp/enable";
        let body = |code: &str| json!({ "proof": proof, "secret": secret, "code": code });
        let wrong = server.post(enable, token, body("abcdef")).await?;
        assert_eq!(reason(&wrong), "wrong_code");
        assert_eq!(
            server.account(&session.access).await?["two_step"],
            Value::Null
        );
        let used = code(&secret, 0)?;
        let codes = server.ok(enable, token, body(&used)).await?["recovery_codes"].clone();
        assert_eq!(codes.as_array().map(Vec::len), Some(10));
        let twice = server.post(enable, token, body(&code(&secret, 1)?)).await?;
        assert_eq!(twice.0, StatusCode::CONFLICT);

        // The password alone no longer signs in.
        let ((_, asked), _) = server
            .login_answer(PASSWORD, Uuid::new_v4())
            .await?
            .ok_or("login")?;
        assert_eq!(asked["status"], "mfa_required");
        assert_eq!(asked["mfa_methods"]["recovery_codes_remaining"], 10);
        assert!(asked.get("access_token").is_none());
        let verify = async |key: &str, value: &Value| {
            let body = json!({ "mfa_challenge_token": asked["mfa_challenge_token"], key: value });
            server.post("/api/v1/auth/mfa/verify", None, body).await
        };
        // The code that turned it on is used up.
        assert_eq!(verify("totp_code", &json!(used)).await?.0, 401);
        let next = json!(code(&secret, 1)?);
        assert_eq!(verify("totp_code", &next).await?.0, 200);
        assert_eq!(verify("totp_code", &next).await?.0, 401);
        assert_eq!(verify("recovery_code", &codes[0]).await?.0, 200);
        assert_eq!(verify("recovery_code", &codes[0]).await?.0, 401);
        assert_eq!(
            server.account(&session.access).await?["two_step"]["recovery_codes_remaining"],
            9
        );

        let fresh = server
            .ok(
                "/api/v1/account/mfa/recovery-codes",
                token,
                json!({ "proof": proof }),
            )
            .await?["recovery_codes"]
            .clone();
        assert_eq!(verify("recovery_code", &codes[1]).await?.0, 401);
        assert_eq!(verify("recovery_code", &fresh[0]).await?.0, 200);

        let off = "/api/v1/account/mfa/disable";
        server.ok(off, token, json!({ "proof": proof })).await?;
        let twice = server.post(off, token, json!({ "proof": proof })).await?;
        assert_eq!(twice.0, StatusCode::CONFLICT);
        assert_eq!(verify("recovery_code", &fresh[1]).await?.0, 401);
        server.sign_in(PASSWORD).await?;
        assert_eq!(
            server.audited(&session).await?,
            [
                "account.two_step_on",
                "account.new_recovery_codes",
                "account.two_step_off"
            ]
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_device_can_be_signed_out() -> TestResult {
    for server in servers().await? {
        let here = server.sign_in(PASSWORD).await?;
        let other = server.sign_in(PASSWORD).await?;
        let devices = server.devices(&here.access).await?;
        assert_eq!(devices.len(), 2);
        for device in &devices {
            assert_eq!(device["name"], "Laptop");
            assert_eq!(device["current"], json!(device["id"] == json!(here.device)));
        }

        let remove = async |token: &str, device: Uuid| {
            let path = format!("/api/v1/account/devices/{device}");
            server.call(Method::DELETE, &path, Some(token), None).await
        };
        assert_eq!(remove(&here.access, Uuid::new_v4()).await?.0, 404);
        assert_eq!(remove(&here.access, other.device).await?.0, 200);
        assert_eq!(remove(&here.access, other.device).await?.0, 404);
        assert_eq!(server.sync(&other.access).await?, StatusCode::UNAUTHORIZED);
        assert_eq!(
            reason(&server.refresh(&other.refresh).await?),
            "device_revoked"
        );
        assert_eq!(server.devices(&here.access).await?.len(), 1);

        // Somebody else's device looks like one that does not exist.
        let stranger = format!("{}@example.test", Uuid::new_v4());
        server.register(&stranger, PASSWORD).await?;
        let server = Server {
            email: stranger,
            ..server
        };
        let stranger = server.sign_in(PASSWORD).await?;
        let path = format!("/api/v1/account/devices/{}", here.device);
        let refused = server
            .call(Method::DELETE, &path, Some(&stranger.access), None)
            .await?;
        assert_eq!(refused.0, 404);
        assert_eq!(server.sync(&here.access).await?, StatusCode::OK);

        // A device can sign itself out too.
        let path = format!("/api/v1/account/devices/{}", stranger.device);
        let own = server
            .call(Method::DELETE, &path, Some(&stranger.access), None)
            .await?;
        assert_eq!(own.0, 200);
        assert_eq!(server.sync(&stranger.access).await?, 401);
    }
    Ok(())
}

#[tokio::test]
async fn a_password_change_is_all_or_nothing() -> TestResult {
    for server in servers().await? {
        let session = server.sign_in(PASSWORD).await?;
        let proof = server.proof(&session, PASSWORD).await?.ok_or("proof")?;
        // Both are ready before either is sent: once one has won, the session
        // of the other could not even start.
        let first = server
            .prepare_change(&session, &proof, "first of two")
            .await?;
        let second = server
            .prepare_change(&session, &proof, "second of two")
            .await?;
        let (first, second) = tokio::join!(
            server.finish_change(&session, first),
            server.finish_change(&session, second),
        );
        let (first, second) = (first?.0, second?.0);
        let winner = match (first.is_success(), second.is_success()) {
            (true, false) => "first of two",
            (false, true) => "second of two",
            both => return Err(format!("one change should win: {both:?}").into()),
        };
        assert!(server.sign_in(winner).await?.user_key == session.user_key);
    }
    Ok(())
}

#[tokio::test]
async fn sign_ups_can_be_closed() -> TestResult {
    let server = server(None, |auth| auth.with_registration_enabled(false), 1_000).await?;
    let password = MasterPassword::new(PASSWORD)?;
    let (_, start) = ClientRegistrationStarted::start(&server.email, &password, kdf()?)?;
    let body = json!({ "email": server.email, "message": STANDARD.encode(start.to_bytes()) });
    let refused = server
        .post("/api/v1/auth/register/start", None, body)
        .await?;
    assert_eq!(refused.0, StatusCode::FORBIDDEN);
    assert_eq!(reason(&refused), "registration_closed");
    Ok(())
}

#[tokio::test]
async fn guessing_the_password_of_an_open_session_is_limited() -> TestResult {
    let server = server(None, |auth| auth, 10).await?;
    server.register(&server.email, PASSWORD).await?;
    let session = server.sign_in(PASSWORD).await?;
    let start = "/api/v1/account/reauth/start";
    let (_, message) =
        ClientLoginStarted::start(&server.email, &MasterPassword::new("guess")?, kdf()?)?;
    let body = json!({ "message": STANDARD.encode(message.to_bytes()) });
    for _ in 0..10 {
        server
            .ok(start, Some(&session.access), body.clone())
            .await?;
    }
    let limited = server.post(start, Some(&session.access), body).await?;
    assert_eq!(limited.0, StatusCode::TOO_MANY_REQUESTS);
    Ok(())
}
