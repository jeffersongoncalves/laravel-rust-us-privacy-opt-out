use laravel::auth::{Authenticatable, RememberToken};
use laravel::config::Env;
use laravel::model::{self, model};
use laravel::testing::prelude::*;
use laravel_rust_privacy::Subject;
use laravel_rust_us_privacy::{UsPrivacyServiceProvider, state};
use laravel_rust_us_privacy_opt_out::{
    COOKIE, ConsentSubject, Details, HonorGlobalPrivacyControl, OptOutRecord, OptOutRight,
    UsPrivacyOptOutServiceProvider, allows, claim, has_consented, has_opted_out, history, opt_in,
    opt_out,
};
use serde_json::{Value, json};

#[model]
#[derive(Authenticatable)]
pub struct User {
    pub id: i64,
    pub email: String,
    #[serde(skip)]
    pub password: Option<laravel::hash::PasswordHash>,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
}

fn app() -> Application {
    Application::configure()
        .replace_env(Env::from_iter([
            ("APP_ENV", "testing"),
            (
                "APP_KEY",
                "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ),
            ("APP_URL", "http://localhost"),
            ("SESSION_DRIVER", "memory"),
            ("DB_CONNECTION", "primary"),
            ("DATABASE_URL", "sqlite::memory:"),
            ("US_PRIVACY_OPT_OUT_ROUTE", "us-privacy/opt-out"),
        ]))
        .with_providers(|providers| {
            providers.add(UsPrivacyServiceProvider::new());
            providers.add(UsPrivacyOptOutServiceProvider::<User>::new());
        })
        .with_auth(|auth, _| {
            auth.session::<model::Users<User>>();
        })
        .with_routing(|route, _| {
            route.web(|route| {
                route
                    .get("/", || async { "ok" })
                    .middleware(HonorGlobalPrivacyControl::<User>::new());
            });
        })
        .refresh_database()
        .create()
}

#[tokio::test]
async fn ledger_sensitive_rules_and_claim() {
    app()
        .scope(async || {
            let browser = ConsentSubject::Anonymous("abc".into());
            let ann = Subject::new("User", 1);
            let user = ConsentSubject::User(ann.clone());
            let (va, ut, md) = (state("VA"), state("UT"), state("MD"));

            assert!(allows(None, OptOutRight::Sale, va.as_ref()).await?);
            assert!(
                !allows(Some(&user), OptOutRight::SensitiveData, va.as_ref()).await?,
                "opt-in state: consent first"
            );
            assert!(
                allows(Some(&user), OptOutRight::SensitiveData, ut.as_ref()).await?,
                "Utah: until they opt out"
            );
            assert!(
                allows(Some(&user), OptOutRight::SensitiveData, None).await?,
                "no state law"
            );

            opt_in(
                &user,
                OptOutRight::SensitiveData,
                Some("va"),
                Details::default(),
            )
            .await?;
            assert!(has_consented(Some(&user), OptOutRight::SensitiveData).await?);
            assert!(allows(Some(&user), OptOutRight::SensitiveData, va.as_ref()).await?);
            assert!(
                !allows(Some(&user), OptOutRight::SensitiveData, md.as_ref()).await?,
                "Maryland: strictly necessary only"
            );

            opt_out(&browser, OptOutRight::Sale, None, Details::default()).await?;
            opt_out(
                &browser,
                OptOutRight::SensitiveData,
                None,
                Details::default(),
            )
            .await?;
            assert!(!allows(Some(&browser), OptOutRight::Sale, va.as_ref()).await?);

            let claimed = claim("abc", &ann).await?;
            assert_eq!(claimed.len(), 2, "the browser decided after the user");
            assert!(has_opted_out(Some(&user), OptOutRight::Sale).await?);
            assert!(
                !allows(Some(&user), OptOutRight::SensitiveData, va.as_ref()).await?,
                "consent withdrawn by the claimed opt-out"
            );
            assert!(claim("abc", &ann).await?.is_empty(), "already claimed");
            assert_eq!(history(&user, None).await?.len(), 3);
            assert_eq!(
                history(&user, Some(OptOutRight::SensitiveData)).await?[0]
                    .state
                    .as_deref(),
                Some("VA")
            );

            let record = OptOutRecord::query().first().await?.unwrap();
            assert!(record.delete().await.is_err(), "append-only");
            Ok::<(), laravel::Error>(())
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn gpc_follows_the_state_law_and_endpoint() {
    let app = app();
    app.get("/")
        .header("sec-gpc", "1")
        .header("cf-ipcountry", "US")
        .header("cf-region-code", "VA")
        .await
        .assert_status(200);
    let first = app
        .get("/")
        .header("sec-gpc", "1")
        .header("cf-ipcountry", "US")
        .header("cf-region-code", "CO")
        .await;
    first.assert_status(200);
    assert!(
        first
            .headers()
            .get_all("set-cookie")
            .iter()
            .any(|cookie| cookie.to_str().unwrap_or_default().starts_with(COOKIE)),
        "a new visitor gets an anonymous id"
    );
    app.get("/")
        .with_cookies_from(&first)
        .header("sec-gpc", "1")
        .header("cf-ipcountry", "US")
        .header("cf-region-code", "CO")
        .await
        .assert_status(200);

    let posted = app
        .post("/us-privacy/opt-out")
        .with_cookies_from(&first)
        .header("content-type", "application/json")
        .header("cf-ipcountry", "US")
        .header("cf-region-code", "TX")
        .body(json!({ "right": "profiling", "opted_out": true }).to_string())
        .await;
    posted.assert_status(201);
    let body: Value = serde_json::from_str(&posted.text()).unwrap();
    assert_eq!(body["action"], "opted_out");
    assert_eq!(body["state"], "TX");

    app.post("/us-privacy/opt-out")
        .header("content-type", "application/json")
        .body(json!({ "right": "everything", "opted_out": true }).to_string())
        .await
        .assert_status(422);

    app.scope(async || {
        let records = OptOutRecord::query().get().await?;
        let rights: Vec<_> = records.iter().map(|r| r.right.as_str()).collect();
        assert_eq!(
            rights,
            ["sale", "targeted_advertising", "profiling"],
            "Virginia has no GPC rule; Colorado recorded once"
        );
        assert_eq!(records[0].source.as_deref(), Some("gpc"));
        assert_eq!(records[0].state.as_deref(), Some("CO"));
        assert_eq!(records[0].anonymous_id, records[2].anonymous_id);
        Ok::<(), laravel::Error>(())
    })
    .await
    .unwrap();
}
