use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Instant,
};

use axum::{
    Json, Router,
    body::Body,
    extract::State as AxumState,
    http::{Request, StatusCode, header},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use clap::Parser;
use ed25519_dalek::{Signer, SigningKey};
use grund_ee::social::{
    Registered, SocialLogin,
    flows::{Protocol, Provider},
};
use grund_server::{
    config::ServeConfig,
    license::{PREFIX, Verifier},
    services::{
        accounts::{AccountsState, OwnerSignupOutcome, RequestMeta, SignupForm},
        entitlements::Entitlements,
        passwords::Passwords,
    },
    state::State,
};
use http_body_util::BodyExt;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

#[derive(Parser)]
pub struct Harness {
    #[command(flatten)]
    serve: ServeConfig,
}

#[derive(Default)]
pub struct MockProvider {
    pub nonce: Option<String>,
    pub subject: String,
    pub email: String,
    pub email_verified: bool,
    pub issuer: String,
}

pub async fn start_provider(mock: Arc<Mutex<MockProvider>>) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    mock.lock().unwrap().issuer = issuer.clone();
    let app = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(|AxumState(mock): AxumState<Arc<Mutex<MockProvider>>>| async move {
                let issuer = mock.lock().unwrap().issuer.clone();
                Json(serde_json::json!({
                    "issuer": issuer,
                    "authorization_endpoint": format!("{issuer}/authorize"),
                    "token_endpoint": format!("{issuer}/token"),
                }))
            }),
        )
        .route(
            "/token",
            post(|AxumState(mock): AxumState<Arc<Mutex<MockProvider>>>, body: String| async move {
                assert!(body.contains("code_verifier="), "the token request carries the PKCE verifier");
                assert!(body.contains("grant_type=authorization_code"));
                let mock = mock.lock().unwrap();
                let claims = serde_json::json!({
                    "iss": mock.issuer, "sub": mock.subject, "aud": "test-client", "exp": 4_000_000_000i64,
                    "nonce": mock.nonce, "email": mock.email, "email_verified": mock.email_verified,
                    "preferred_username": "Ada Lovelace",
                });
                let id_token = format!("e30.{}.sig", URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap()));
                Json(serde_json::json!({ "access_token": "x", "id_token": id_token }))
            }),
        )
        .with_state(mock);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    issuer
}

pub fn license(key: &SigningKey) -> String {
    let claims = serde_json::json!({
        "v": 1, "kid": "test-only", "id": "lic_test", "customer": "cus_test", "plan": "pro",
        "features": ["social_login"], "issued_at": 0, "not_before": 0, "expires_at": 4_000_000_000i64,
    });
    let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
    let signed = format!("{PREFIX}{payload}");
    format!(
        "{signed}.{}",
        URL_SAFE_NO_PAD.encode(key.sign(signed.as_bytes()).to_bytes())
    )
}

pub async fn state_with(pool: PgPool, issuer: &str, extra: &[&str]) -> State {
    grund_store::migrate(&pool).await.unwrap();
    let base = [
        "grund",
        "--database-url",
        "postgres://unused/grund",
        "--dev-mode",
        "true",
        "--public-url",
        "http://127.0.0.1:1",
        "--organisations",
        "multi",
    ];
    let mut serve = Harness::try_parse_from(base.iter().chain(extra))
        .unwrap()
        .serve;
    serve.validate().unwrap();
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).unwrap();
    let key = SigningKey::from_bytes(&seed);
    let verifier = Verifier::with_keys([("test-only".to_string(), key.verifying_key().to_bytes())]);
    let entitlements = Entitlements::from_key(Some(&license(&key)), &verifier, chrono::Utc::now());
    let provider = Provider {
        id: "oidc",
        name: "Test SSO".into(),
        icon: "key",
        protocol: Protocol::Oidc {
            issuer: issuer.to_string(),
        },
        client_id: "test-client".into(),
        client_secret: "test-secret".into(),
    };
    let events = grund_store::eventing::Log::new(pool.clone());
    events.provision().await.unwrap();
    let secret = Arc::new(grund_server::secrets::SecretKey::generate());
    let certificates =
        grund_server::certificates::Certificates::new(&serve, pool.clone(), secret.clone());
    State {
        config: Arc::new(serve),
        events: events.clone(),
        pool,
        nats: None,
        secret,
        certificates,
        health: nostatus::StatusState::empty(),
        passwords: Passwords::new().unwrap(),
        entitlements: Arc::new(entitlements),
        billing: grund_server::services::billing::Billing::Free,
        capacity: grund_server::services::capacity::Capacity::None,
        deletions: grund_server::sagas::Deletions::new(events.clone()),
        extensions: Arc::new(vec![Arc::new(Registered(Arc::new(SocialLogin::with(
            vec![provider],
            grund_ee::social::http_client().unwrap(),
        ))))]),
        started: Instant::now(),
        wakes: grund_server::wakes::Wakes::default(),
        hearing: Arc::new(grund_server::hearing::Hearing::new(chrono::Utc::now())),
    }
}

pub async fn create_instance_owner(state: &State) {
    let mut random = [0u8; 32];
    getrandom::fill(&mut random).unwrap();
    let token = format!(
        "{}{}",
        grund_server::setup_link::PREFIX,
        URL_SAFE_NO_PAD.encode(random)
    );
    let digest = grund_server::setup_link::digest(&state.secret, &token);
    let issued =
        grund_store::setup_links::mint(&state.pool, &digest, grund_server::setup_link::TTL)
            .await
            .unwrap();
    assert!(matches!(
        issued,
        grund_store::setup_links::Minted::Issued(_)
    ));
    let outcome = state
        .accounts()
        .sign_up_owner(
            &token,
            SignupForm {
                username: "instance-owner".into(),
                email: "instance-owner@example.test".into(),
                password: "a long owner password".into(),
            },
            &RequestMeta {
                request_id: Uuid::now_v7(),
                address: "127.0.0.1".into(),
            },
        )
        .await
        .unwrap();
    assert!(matches!(outcome, OwnerSignupOutcome::SignedIn { .. }));
}

pub struct Browser {
    pub app: Router,
    pub cookies: Vec<(String, String)>,
}

pub struct Page {
    pub status: StatusCode,
    pub location: String,
    pub body: String,
}

impl Browser {
    pub async fn send(&mut self, method: &str, uri: &str, form: Option<String>) -> Page {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::ORIGIN, "http://127.0.0.1:1")
            .header(
                header::COOKIE,
                self.cookies
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join("; "),
            );
        if form.is_some() {
            request = request.header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        }
        let mut request = request.body(Body::from(form.unwrap_or_default())).unwrap();
        request
            .extensions_mut()
            .insert(axum::extract::ConnectInfo(SocketAddr::from((
                [127, 0, 0, 1],
                9,
            ))));
        let response = self.app.clone().oneshot(request).await.unwrap();
        for set in response.headers().get_all(header::SET_COOKIE) {
            let pair = set.to_str().unwrap().split(';').next().unwrap();
            let (name, value) = pair.split_once('=').unwrap();
            self.cookies.retain(|(k, _)| k != name);
            if !value.is_empty() {
                self.cookies.push((name.to_string(), value.to_string()));
            }
        }
        let status = response.status();
        let location = response
            .headers()
            .get(header::LOCATION)
            .map(|v| v.to_str().unwrap().to_string())
            .unwrap_or_default();
        let body = String::from_utf8(
            response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        Page {
            status,
            location,
            body,
        }
    }

    pub fn has_session(&self) -> bool {
        self.cookies.iter().any(|(k, _)| k == "grund_session")
    }
}

pub fn csrf(body: &str) -> String {
    let start = body.find("name=\"csrf\" value=\"").unwrap() + 19;
    body[start..start + body[start..].find('"').unwrap()].to_string()
}

pub fn query_param(url: &str, name: &str) -> String {
    let query = url.split_once('?').unwrap().1;
    serde_urlencoded::from_str::<Vec<(String, String)>>(query)
        .unwrap()
        .into_iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v)
        .unwrap_or_default()
}

pub async fn authorize(browser: &mut Browser, mock: &Arc<Mutex<MockProvider>>) -> Page {
    let start = browser.send("GET", "/auth/oidc/start", None).await;
    assert_eq!(start.status, StatusCode::SEE_OTHER);
    assert!(start.location.contains("/authorize?"), "{}", start.location);
    assert_eq!(
        query_param(&start.location, "code_challenge_method"),
        "S256"
    );
    assert_eq!(query_param(&start.location, "code_challenge").len(), 43);
    mock.lock().unwrap().nonce = Some(query_param(&start.location, "nonce"));
    let state = query_param(&start.location, "state");
    browser
        .send(
            "GET",
            &format!("/auth/oidc/callback?code=c0de&state={state}"),
            None,
        )
        .await
}
