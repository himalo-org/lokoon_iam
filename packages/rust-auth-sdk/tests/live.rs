//! Against a running auth-service. Skipped unless LOKOON_AUTH_ISSUER is set, e.g.
//! LOKOON_AUTH_ISSUER=http://localhost:8005/realms/lokoon LOKOON_M2M_SECRET=... cargo test --test live
use lokoon_auth::{ClientCredentials, Config, Error, Validator};

#[tokio::test]
async fn m2m_token_validates_against_live_jwks() {
    let Ok(issuer) = std::env::var("LOKOON_AUTH_ISSUER") else {
        eprintln!("LOKOON_AUTH_ISSUER not set; skipping");
        return;
    };
    let secret = std::env::var("LOKOON_M2M_SECRET")
        .unwrap_or_else(|_| "dev_iam_mgmt_api_secret_change_me".into());
    let cc = ClientCredentials::new(&issuer, "lokoon-iam-management-api", &secret);
    let token = cc.token().await.expect("client_credentials");
    assert_eq!(
        cc.token().await.unwrap(),
        token,
        "second call served from cache"
    );

    let p = Validator::new(Config::new(&issuer, "lokoon-user-service"))
        .validate(&token)
        .await
        .expect("valid live token");
    assert_eq!(p.client_id.as_deref(), Some("lokoon-iam-management-api"));

    let wrong = Validator::new(Config::new(&issuer, "no-such-audience"));
    assert_eq!(wrong.validate(&token).await.unwrap_err(), Error::Audience);

    let bad = ClientCredentials::new(&issuer, "lokoon-iam-management-api", "wrong-secret");
    assert!(matches!(bad.token().await, Err(Error::Upstream(_))));
}
