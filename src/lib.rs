//! US state privacy opt-outs for Laravel for Rust: an append-only ledger of the consumer's
//! opt-outs of sale, targeted advertising and profiling, and of their consent to (or opt-out of)
//! sensitive data processing, for users and anonymous visitors, with the consumer's state;
//! Global Privacy Control honored where the state law requires it, through
//! [`HonorGlobalPrivacyControl`]; [`allows`] per state rules; an optional `POST` endpoint and
//! claiming a visitor's choices on login.

use std::marker::PhantomData;

use laravel::auth::Authenticatable;
use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::cookie::Cookie;
use laravel::foundation::ServiceProvider;
use laravel::http::{IntoResponse, Json, Middleware, Next, Request, Response};
use laravel::model::{Changes, Hooks, create, model};
use laravel::time::{Timestamp, ToSpan};
use laravel_rust_us_privacy::{Sensitive, StateRules};
use serde_json::{Value, json};

pub use laravel_rust_privacy::{ConsentSubject, Details, Subject};

/// The cookie holding a visitor's anonymous id.
pub const COOKIE: &str = "us_privacy_opt_out_id";

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OptOutRight {
    /// Opt out of the sale of personal data (every state).
    Sale,
    /// Opt out of targeted advertising (every state).
    TargetedAdvertising,
    /// Opt out of profiling in furtherance of decisions with legal or similarly significant
    /// effects.
    Profiling,
    /// Processing of sensitive data. In the opt-in states an opt-in is the consumer's consent and
    /// an opt-out withdraws it; in Utah and Iowa an opt-out is the right to opt out.
    SensitiveData,
}

impl OptOutRight {
    /// The rights a universal opt-out signal (Global Privacy Control) exercises.
    pub const SIGNALLED: [Self; 2] = [Self::Sale, Self::TargetedAdvertising];

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sale => "sale",
            Self::TargetedAdvertising => "targeted_advertising",
            Self::Profiling => "profiling",
            Self::SensitiveData => "sensitive_data",
        }
    }
}

pub const OPTED_OUT: &str = "opted_out";
pub const OPTED_IN: &str = "opted_in";

/// When `Sec-GPC: 1` counts as an opt-out of sale and targeted advertising.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HonorGpc {
    /// In the states whose law requires honoring universal opt-out mechanisms, from the date it
    /// does.
    Required,
    Always,
    Never,
}

/// Package config.
#[derive(Debug, Clone)]
pub struct OptOutConfig {
    /// `US_PRIVACY_OPT_OUT_STORE_REQUEST`, default true: keep the IP address and user agent with
    /// each choice made through a request.
    pub store_request: bool,
    /// `US_PRIVACY_OPT_OUT_HONOR_GPC`: `required` (default), `always` or `never`.
    pub honor_gpc: HonorGpc,
    /// `US_PRIVACY_OPT_OUT_ROUTE`: path of the `POST` endpoint; unset = no endpoint.
    pub route: Option<String>,
}

impl Default for OptOutConfig {
    fn default() -> Self {
        Self {
            store_request: true,
            honor_gpc: HonorGpc::Required,
            route: None,
        }
    }
}

fn config() -> OptOutConfig {
    laravel::config::config().section::<OptOutConfig>().clone()
}

/// One immutable opt-out or opt-in. A new choice is a new row; only `ip_address` and
/// `user_agent` may change, so a consumer can still be deidentified.
#[model(hooks, table = "us_privacy_opt_outs")]
pub struct OptOutRecord {
    pub id: i64,
    pub subject_type: Option<String>,
    pub subject_id: Option<String>,
    pub anonymous_id: Option<String>,
    /// [`OptOutRight::as_str`].
    pub right: String,
    /// [`OPTED_OUT`] or [`OPTED_IN`].
    pub action: String,
    /// The consumer's two-letter state, when known.
    pub state: Option<String>,
    /// `form`, `gpc`, `claimed`...
    pub source: Option<String>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub metadata: Option<Value>,
    pub created_at: Timestamp,
}

impl Hooks for OptOutRecord {
    async fn updating(&mut self, changes: &Changes<Self>) -> laravel::Result<()> {
        if changes
            .iter()
            .any(|change| !["ip_address", "user_agent"].contains(&change.column))
        {
            return Err(laravel::Error::msg(
                "Opt-out records are append-only: record a new choice instead.",
            ));
        }
        Ok(())
    }

    async fn deleting(&self) -> laravel::Result<()> {
        Err(laravel::Error::msg(
            "Opt-out records are append-only and cannot be deleted. Deidentify them instead.",
        ))
    }
}

impl OptOutRecord {
    #[must_use]
    pub fn is_opt_out(&self) -> bool {
        self.action == OPTED_OUT
    }
}

async fn write(
    subject: &ConsentSubject,
    right: OptOutRight,
    action: &str,
    state: Option<&str>,
    details: Details,
) -> laravel::Result<OptOutRecord> {
    let (subject_type, subject_id, anonymous_id) = match subject {
        ConsentSubject::User(user) => (Some(user.kind.clone()), Some(user.id.clone()), None),
        ConsentSubject::Anonymous(id) => (None, None, Some(id.clone())),
    };
    create!(OptOutRecord {
        subject_type,
        subject_id,
        anonymous_id,
        right: right.as_str(),
        action,
        state: state.map(str::to_ascii_uppercase),
        source: details.source,
        ip_address: details.ip_address,
        user_agent: details.user_agent,
        metadata: details.metadata,
        created_at: Timestamp::now(),
    })
    .await
}

/// `state`: the consumer's two-letter state, when known.
///
/// # Errors
///
/// When the insert fails.
pub async fn opt_out(
    subject: &ConsentSubject,
    right: OptOutRight,
    state: Option<&str>,
    details: Details,
) -> laravel::Result<OptOutRecord> {
    write(subject, right, OPTED_OUT, state, details).await
}

/// The consumer opts back in or, for sensitive data, gives consent.
///
/// # Errors
///
/// When the insert fails.
pub async fn opt_in(
    subject: &ConsentSubject,
    right: OptOutRight,
    state: Option<&str>,
    details: Details,
) -> laravel::Result<OptOutRecord> {
    write(subject, right, OPTED_IN, state, details).await
}

fn query(subject: &ConsentSubject) -> laravel::db::Builder<OptOutRecord> {
    match subject {
        ConsentSubject::User(user) => OptOutRecord::query().filter(
            OptOutRecord::subject_type.eq(user.kind.clone())
                & OptOutRecord::subject_id.eq(user.id.clone()),
        ),
        ConsentSubject::Anonymous(id) => {
            OptOutRecord::query().filter(OptOutRecord::anonymous_id.eq(id.clone()))
        }
    }
}

/// # Errors
///
/// When the query fails.
pub async fn latest(
    subject: &ConsentSubject,
    right: OptOutRight,
) -> laravel::Result<Option<OptOutRecord>> {
    query(subject)
        .filter(OptOutRecord::right.eq(right.as_str()))
        .order_by(OptOutRecord::id.desc())
        .first()
        .await
}

/// Every choice, oldest first, optionally for one right.
///
/// # Errors
///
/// When the query fails.
pub async fn history(
    subject: &ConsentSubject,
    right: Option<OptOutRight>,
) -> laravel::Result<Vec<OptOutRecord>> {
    let mut records = query(subject);
    if let Some(right) = right {
        records = records.filter(OptOutRecord::right.eq(right.as_str()));
    }
    records.order_by(OptOutRecord::id.asc()).get().await
}

/// # Errors
///
/// When the query fails.
pub async fn has_opted_out(
    subject: Option<&ConsentSubject>,
    right: OptOutRight,
) -> laravel::Result<bool> {
    match subject {
        Some(subject) => Ok(latest(subject, right)
            .await?
            .is_some_and(|record| record.is_opt_out())),
        None => Ok(false),
    }
}

/// The consumer's latest choice is an opt-in (for sensitive data: consent).
///
/// # Errors
///
/// When the query fails.
pub async fn has_consented(
    subject: Option<&ConsentSubject>,
    right: OptOutRight,
) -> laravel::Result<bool> {
    match subject {
        Some(subject) => Ok(latest(subject, right)
            .await?
            .is_some_and(|record| !record.is_opt_out())),
        None => Ok(false),
    }
}

/// Whether you may process this consumer's data for `right` under `rules` (their state's law;
/// `None` when no state law applies). Sale, targeted advertising and profiling: unless they opted
/// out. Sensitive data: with their consent in the opt-in states, unless they opted out in Utah
/// and Iowa, and never beyond what is strictly necessary in Maryland.
///
/// # Errors
///
/// When the query fails.
pub async fn allows(
    subject: Option<&ConsentSubject>,
    right: OptOutRight,
    rules: Option<&StateRules>,
) -> laravel::Result<bool> {
    match rules {
        Some(rules) if right == OptOutRight::SensitiveData => match rules.sensitive {
            Sensitive::OptOut => Ok(!has_opted_out(subject, right).await?),
            Sensitive::OptIn => has_consented(subject, right).await,
            Sensitive::StrictlyNecessary => Ok(false),
        },
        _ => Ok(!has_opted_out(subject, right).await?),
    }
}

/// Carry a visitor's choices over to the account they log into. For each right, the visitor's
/// latest choice is copied (source `claimed`) unless the user already decided after it.
///
/// # Errors
///
/// When a query fails.
pub async fn claim(anonymous_id: &str, user: &Subject) -> laravel::Result<Vec<OptOutRecord>> {
    let visitor = ConsentSubject::Anonymous(anonymous_id.to_owned());
    let owner = ConsentSubject::User(user.clone());
    let mut seen = Vec::new();
    let mut claimed = Vec::new();
    for record in query(&visitor)
        .order_by(OptOutRecord::id.desc())
        .get()
        .await?
    {
        if seen.contains(&record.right) {
            continue;
        }
        seen.push(record.right.clone());
        let own = query(&owner)
            .filter(OptOutRecord::right.eq(record.right.clone()))
            .order_by(OptOutRecord::id.desc())
            .first()
            .await?;
        if let Some(own) = own {
            // A claimed record counts as of the choice it copied.
            let order = if own.source.as_deref() == Some("claimed") {
                own.metadata
                    .as_ref()
                    .and_then(|m| m.get("claimed_record_id"))
                    .and_then(Value::as_i64)
                    .unwrap_or(own.id)
            } else {
                own.id
            };
            if order >= record.id {
                continue;
            }
        }
        claimed.push(
            create!(OptOutRecord {
                subject_type: Some(user.kind.clone()),
                subject_id: Some(user.id.clone()),
                anonymous_id: None::<String>,
                right: record.right.clone(),
                action: record.action.clone(),
                state: record.state.clone(),
                source: Some("claimed".to_owned()),
                ip_address: record.ip_address.clone(),
                user_agent: record.user_agent.clone(),
                metadata: Some(
                    json!({ "anonymous_id": anonymous_id, "claimed_record_id": record.id })
                ),
                created_at: Timestamp::now(),
            })
            .await?,
        );
    }
    Ok(claimed)
}

/// After a login: carry the visitor's choices (from the [`COOKIE`]) over to `user`.
///
/// # Errors
///
/// When a query fails.
pub async fn claim_visitor(
    request: &Request,
    user: &Subject,
) -> laravel::Result<Vec<OptOutRecord>> {
    match request.cookie(COOKIE).filter(|id| !id.is_empty()) {
        Some(id) => claim(&id, user).await,
        None => Ok(Vec::new()),
    }
}

/// Who is asking: the logged-in user, or the visitor of the [`COOKIE`]; a new visitor gets a new
/// id, returned second so the caller sets the cookie.
async fn visitor<U: Authenticatable>(
    request: &Request,
) -> laravel::Result<(ConsentSubject, Option<String>)> {
    if let Some(user) = request.user::<U>().await? {
        return Ok((ConsentSubject::User(Subject::of(&user)), None));
    }
    if let Some(id) = request.cookie(COOKIE).filter(|id| !id.is_empty()) {
        return Ok((ConsentSubject::Anonymous(id), None));
    }
    let id = laravel::str::uuid().to_string();
    Ok((ConsentSubject::Anonymous(id.clone()), Some(id)))
}

fn with_visitor_cookie(response: Response, new_id: Option<String>) -> Response {
    match new_id {
        Some(id) => response.with_cookie(Cookie::new(COOKIE, id).max_age(400.days()).path("/")),
        None => response,
    }
}

fn request_details(request: &Request, source: &str) -> Details {
    let details = if config().store_request {
        Details::from_request(request)
    } else {
        Details::default()
    };
    details.source(source)
}

fn sends_gpc(request: &Request) -> bool {
    request.header("sec-gpc").map(str::trim) == Some("1")
}

/// Whether the request carries a Global Privacy Control signal you must (or chose to) honor.
#[must_use]
pub fn honors_signal(request: &Request, rules: Option<&StateRules>) -> bool {
    sends_gpc(request)
        && match config().honor_gpc {
            HonorGpc::Always => true,
            HonorGpc::Never => false,
            HonorGpc::Required => {
                rules.is_some_and(|rules| rules.requires_universal_opt_out(laravel::time::today()))
            }
        }
}

/// [`allows`] for the visitor of a request: the logged-in user or the cookie's visitor, the rules
/// of their state, and a Global Privacy Control signal counting as an opt-out of sale and
/// targeted advertising wherever it must be honored.
///
/// # Errors
///
/// When a query fails.
pub async fn allows_for_request<U: Authenticatable>(
    request: &Request,
    right: OptOutRight,
) -> laravel::Result<bool> {
    let rules = laravel_rust_us_privacy::rules_for_request(request, laravel::time::today());
    if OptOutRight::SIGNALLED.contains(&right) && honors_signal(request, rules.as_ref()) {
        return Ok(false);
    }
    let subject = match request.user::<U>().await? {
        Some(user) => Some(ConsentSubject::User(Subject::of(&user))),
        None => request
            .cookie(COOKIE)
            .filter(|id| !id.is_empty())
            .map(ConsentSubject::Anonymous),
    };
    allows(subject.as_ref(), right, rules.as_ref()).await
}

/// Records a Global Privacy Control signal (`Sec-GPC: 1`) once, as an opt-out of sale and targeted
/// advertising (source `gpc`) for the user or the visitor sending it, where it must be honored.
pub struct HonorGlobalPrivacyControl<U>(PhantomData<fn() -> U>);

impl<U> HonorGlobalPrivacyControl<U> {
    #[must_use]
    pub const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<U> Default for HonorGlobalPrivacyControl<U> {
    fn default() -> Self {
        Self::new()
    }
}

impl<U> Clone for HonorGlobalPrivacyControl<U> {
    fn clone(&self) -> Self {
        Self::new()
    }
}

impl<U: Authenticatable> Middleware for HonorGlobalPrivacyControl<U> {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let rules = laravel_rust_us_privacy::rules_for_request(&request, laravel::time::today());
        if !honors_signal(&request, rules.as_ref()) {
            return Ok(next.run(request).await);
        }
        let (subject, new_id) = visitor::<U>(&request).await?;
        let state = laravel_rust_us_privacy::state_from_request(&request);
        for right in OptOutRight::SIGNALLED {
            if !has_opted_out(Some(&subject), right).await? {
                opt_out(
                    &subject,
                    right,
                    state.as_deref(),
                    request_details(&request, "gpc"),
                )
                .await?;
            }
        }
        Ok(with_visitor_cookie(next.run(request).await, new_id))
    }
}

/// What your "Your Privacy Choices" links and the sensitive data consent post.
#[derive(Debug, serde::Deserialize)]
pub struct Choice {
    pub right: OptOutRight,
    pub opted_out: bool,
}

/// `POST` `{"right": "sale" | "targeted_advertising" | "profiling" | "sensitive_data", "opted_out":
/// bool}`: records the user's or visitor's choice (source `form`) with the state from the request,
/// answers `201 {"right", "action", "state"}`. `opted_out: false` on `sensitive_data` gives
/// consent.
///
/// # Errors
///
/// `422` for a bad body; query errors.
pub async fn record_choice<U: Authenticatable>(request: Request) -> laravel::Result<Response> {
    let (subject, new_id) = visitor::<U>(&request).await?;
    let details = request_details(&request, "form");
    let state = laravel_rust_us_privacy::state_from_request(&request);
    let body = laravel::axum::body::to_bytes(request.into_http().into_body(), 16 * 1024)
        .await
        .map_err(|_| laravel::abort(413))?;
    let choice: Choice = serde_json::from_slice(&body).map_err(|_| {
        laravel::abort_with(
            422,
            "Send {\"right\": \"sale\" | \"targeted_advertising\" | \"profiling\" | \"sensitive_data\", \"opted_out\": bool}.",
        )
    })?;
    let record = if choice.opted_out {
        opt_out(&subject, choice.right, state.as_deref(), details).await?
    } else {
        opt_in(&subject, choice.right, state.as_deref(), details).await?
    };
    let response = (
        laravel::http::StatusCode::CREATED,
        Json(json!({ "right": record.right, "action": record.action, "state": record.state })),
    )
        .into_response();
    Ok(with_visitor_cookie(response, new_id))
}

/// Registers the migration and, when `US_PRIVACY_OPT_OUT_ROUTE` is set, the `POST` endpoint in the
/// `web` group. Add [`HonorGlobalPrivacyControl`] to your routes yourself.
pub struct UsPrivacyOptOutServiceProvider<U>(PhantomData<fn() -> U>);

impl<U> UsPrivacyOptOutServiceProvider<U> {
    #[must_use]
    pub fn new() -> Self {
        Self(PhantomData)
    }
}

impl<U> Default for UsPrivacyOptOutServiceProvider<U> {
    fn default() -> Self {
        Self::new()
    }
}

impl<U: Authenticatable> ServiceProvider for UsPrivacyOptOutServiceProvider<U> {
    fn config(&self, config: &mut Config, env: &Env) {
        let defaults = OptOutConfig::default();
        let honor_gpc = match env.get::<String>("US_PRIVACY_OPT_OUT_HONOR_GPC").as_deref() {
            Some("always") => HonorGpc::Always,
            Some("never") => HonorGpc::Never,
            _ => HonorGpc::Required,
        };
        config.set(OptOutConfig {
            store_request: env
                .get("US_PRIVACY_OPT_OUT_STORE_REQUEST")
                .unwrap_or(defaults.store_request),
            honor_gpc,
            route: env
                .get::<String>("US_PRIVACY_OPT_OUT_ROUTE")
                .filter(|path| !path.is_empty()),
        });
    }

    fn register(&self, app: &mut Registrar) {
        app.migrations().add(migrations());
        if let Some(path) = app.config().section::<OptOutConfig>().route.clone() {
            let path = format!("/{}", path.trim_matches('/'));
            app.routing().web(move |route| {
                route.post(&path, record_choice::<U>);
            });
        }
    }
}

laravel::db::migrations!(fn migrations = "database/migrations");
