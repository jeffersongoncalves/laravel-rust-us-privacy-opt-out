![Laravel Rust US Privacy Opt-Out](banners/laravel-rust-us-privacy-opt-out.png)

# Laravel Rust US Privacy Opt-Out

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-rust-us-privacy-opt-out?style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-us-privacy-opt-out/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-rust-us-privacy-opt-out/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-us-privacy-opt-out/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-rust-us-privacy-opt-out?style=flat-square)](LICENSE.md)

US state privacy opt-outs for [Laravel for Rust](https://laravel.com/rust): an append-only ledger of the consumer's opt-outs of sale, targeted advertising and profiling, and of their consent to (or opt-out of) sensitive data processing, for users and anonymous visitors, with the consumer's state. Global Privacy Control is honored where the state law requires it (from [laravel-rust-us-privacy](https://github.com/jeffersongoncalves/laravel-rust-us-privacy)), `allows` applies each state's sensitive data rule, and an optional `POST` endpoint records the choices of your "Your Privacy Choices" links; a visitor's choices carry over on login.

Rust port of [jeffersongoncalves/laravel-us-privacy-opt-out](https://github.com/jeffersongoncalves/laravel-us-privacy-opt-out).

> Laravel for Rust is in beta (0.x). This crate follows it and may break with it until 1.0.
>
> This crate gives you tooling. It does not make you compliant on its own.

## Installation

```toml
[dependencies]
laravel-rust-us-privacy = { git = "https://github.com/jeffersongoncalves/laravel-rust-us-privacy" }
laravel-rust-us-privacy-opt-out = { git = "https://github.com/jeffersongoncalves/laravel-rust-us-privacy-opt-out" }
```

```rust
providers.add(UsPrivacyServiceProvider::new());
providers.add(UsPrivacyOptOutServiceProvider::<User>::new()); // migration + optional endpoint

route.web(|route| {
    route.get("/", home).middleware(HonorGlobalPrivacyControl::<User>::new());
});
```

| Env | Default | |
|---|---|---|
| `US_PRIVACY_OPT_OUT_HONOR_GPC` | `required` | `Sec-GPC: 1` as an opt-out of sale and targeted advertising: `required` in the states whose law requires it (from the date it does), `always`, or `never` |
| `US_PRIVACY_OPT_OUT_STORE_REQUEST` | `true` | Keep the IP address and user agent with each choice made through a request |
| `US_PRIVACY_OPT_OUT_ROUTE` | | Path of the `POST` endpoint (e.g. `us-privacy/opt-out`); unset = no endpoint |

Visitors without an account get a random id in the `us_privacy_opt_out_id` cookie.

## Usage

```rust
use laravel_rust_us_privacy::state;
use laravel_rust_us_privacy_opt_out::{self as optout, ConsentSubject, Details, OptOutRight};

let user = ConsentSubject::User(Subject::of(&ann));
optout::opt_out(&user, OptOutRight::Sale, Some("VA"), Details::default().source("email")).await?;
optout::opt_in(&user, OptOutRight::SensitiveData, Some("VA"), Details::default()).await?; // consent

optout::allows(Some(&user), OptOutRight::TargetedAdvertising, state("VA").as_ref()).await?;
// SensitiveData: consent in the opt-in states, until opt-out in Utah and Iowa, never in Maryland
optout::allows_for_request::<User>(&request, OptOutRight::Sale).await?; // user or cookie, their state, GPC
optout::honors_signal(&request, rules.as_ref());
optout::has_opted_out(Some(&user), OptOutRight::Profiling).await?;
optout::history(&user, None).await?;
optout::claim_visitor(&request, &Subject::of(&ann)).await?; // after login
```

Rights: `sale`, `targeted_advertising`, `profiling`, `sensitive_data`. A GPC signal opts out of `sale` and `targeted_advertising` (`OptOutRight::SIGNALLED`), recorded once with source `gpc`.

The endpoint takes `{"right": "...", "opted_out": bool}` and answers `201 {"right", "action", "state"}`; `opted_out: false` on `sensitive_data` gives consent.

Records are append-only: updating anything but `ip_address`/`user_agent`, or deleting, is an error.

## Errors

Every async function returns `laravel::Result` (query errors); a bad endpoint body is a `422`. Differences from the PHP package: subjects are `ConsentSubject` (user `Subject` or anonymous id) instead of models, no `OptOutRecorded` event, and the state is passed to `opt_out`/`opt_in` (the endpoint and middleware read it from the request).

## Testing

```bash
cargo test
```

On Windows, run the database tests in Docker (`rust:1`); SQLite paths on `D:\` trip the test database.

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
