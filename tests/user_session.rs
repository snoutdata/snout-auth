//! `POST /admin/users/{id}/session` against a real Postgres: a session for exactly the person named,
//! an SSO-only person, one of two people sharing an address (an email row and an SSO row) and a
//! plain email person alike, and none for a banned or deleted one, or for a caller who is not an
//! admin. Skips without AUTH_TEST_DATABASE_URL; `bash tests/db.sh` runs it with one.

use std::collections::HashMap;
use std::sync::Arc;

use axum::body::Body;
use serde_json::{Map, Value, json};
use snout_auth::api::{App, router, signup};
use snout_auth::config::{Config, Env};
use snout_auth::mailer::Mailer;
use snout_auth::models::{identity, user};
use snout_auth::ratelimit::Limits;
use snout_auth::{db, jwt, migrate};
use tokio_postgres::NoTls;
use tower::Service;
use uuid::Uuid;

const SECRET: &str = "a-secret-of-at-least-thirty-two-characters";
const NAMESPACE: &str = "snout_identity";

fn app(url: &str) -> Arc<App> {
	let mut m = HashMap::new();
	for (k, v) in [
		("AUTH_DB_DATABASE_URL", url),
		("AUTH_DB_NAMESPACE", NAMESPACE),
		("AUTH_SITE_URL", "http://app.test"),
		("AUTH_JWT_SECRET", SECRET),
	] {
		m.insert(k.to_string(), v.to_string());
	}
	let config = Arc::new(Config::from_env(&Env::from_map(m)).unwrap());
	let http = reqwest::Client::new();
	Arc::new(App {
		pool: db::pool(&config.database_url, &config.namespace, 2).unwrap(),
		mailer: Mailer::new(config.clone(), http.clone()).unwrap(),
		limits: Limits::new(&config),
		http,
		saml: None,
		oidc: Default::default(),
		otp_guesses: Default::default(),
		db_code_misses: Default::default(),
		config,
	})
}

fn bearer(role: &str) -> String {
	let exp = time::OffsetDateTime::now_utc().unix_timestamp() + 600;
	jwt::sign(&json!({ "role": role, "exp": exp, "sub": "" }), SECRET)
}

async fn ask(app: &Arc<App>, path: &str, token: &str) -> (u16, Value) {
	let req = axum::http::Request::builder()
		.method("POST")
		.uri(path)
		.header("authorization", format!("Bearer {token}"))
		.body(Body::empty())
		.unwrap();
	let res = router(app.clone()).call(req).await.unwrap();
	let status = res.status().as_u16();
	let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
		.await
		.unwrap();
	(
		status,
		serde_json::from_slice(&bytes).unwrap_or(Value::Null),
	)
}

/// A person as sign-up (`email`) or a SAML provider's first sign-in (`sso:<id>`) makes them.
async fn person(app: &App, email: &str, provider: &str) -> Uuid {
	let conn = app.pool.get().await.unwrap();
	let mut u = user::new_user(email, "", Some(String::new()), "authenticated", None);
	u.is_sso_user = provider != "email";
	u.email_confirmed_at = Some(snout_auth::json::now());
	let mut meta = Map::new();
	meta.insert("provider".into(), json!(provider));
	meta.insert("providers".into(), json!([provider]));
	u.app_metadata = Some(meta);
	signup::create_user(&conn, &mut u, "authenticated")
		.await
		.unwrap();
	let mut data = Map::new();
	data.insert(
		"sub".into(),
		json!(if provider == "email" {
			u.id.to_string()
		} else {
			email.to_string()
		}),
	);
	data.insert("email".into(), json!(email));
	identity::insert(&conn, u.id, provider, data).await.unwrap();
	u.id
}

#[tokio::test]
async fn a_session_is_made_for_exactly_the_person_named() {
	let Ok(admin_url) = std::env::var("AUTH_TEST_DATABASE_URL") else {
		eprintln!("skipped: AUTH_TEST_DATABASE_URL is not set (tests/db.sh sets it)");
		return;
	};
	let (admin, connection) = tokio_postgres::connect(&admin_url, NoTls).await.unwrap();
	tokio::spawn(connection);
	let name = format!("auth_user_session_{}", std::process::id());
	for statement in [
		format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"),
		format!("CREATE DATABASE {name}"),
	] {
		admin.batch_execute(&statement).await.unwrap();
	}
	let url = match admin_url.rsplit_once('/') {
		Some((base, _)) => format!("{base}/{name}"),
		None => unreachable!(),
	};
	{
		let (client, connection) = tokio_postgres::connect(&url, NoTls).await.unwrap();
		tokio::spawn(connection);
		client
			.batch_execute(&format!("create schema {NAMESPACE}"))
			.await
			.unwrap();
	}
	let app = app(&url);
	migrate::run(&app.pool, NAMESPACE).await.unwrap();

	let sso = format!("sso:{}", Uuid::new_v4());
	let shared_email = person(&app, "both@example.com", "email").await;
	let shared_sso = person(&app, "both@example.com", &sso).await;
	let sso_only = person(&app, "sso-only@example.com", &sso).await;
	let plain = person(&app, "plain@example.com", "email").await;
	let service = bearer("service_role");

	for (id, email, provider) in [
		(shared_sso, "both@example.com", sso.as_str()),
		(shared_email, "both@example.com", "email"),
		(sso_only, "sso-only@example.com", sso.as_str()),
		(plain, "plain@example.com", "email"),
	] {
		let (status, body) = ask(&app, &format!("/admin/users/{id}/session"), &service).await;
		assert_eq!(status, 200, "{email} {provider}: {body}");
		assert!(
			body.get("refresh_token").is_none(),
			"no refresh token is handed out"
		);
		let claims = jwt::verify(body["access_token"].as_str().unwrap(), SECRET).unwrap();
		assert_eq!(claims["sub"], json!(id.to_string()), "the very row named");
		assert_eq!(claims["email"], json!(email));
		assert_eq!(
			claims["app_metadata"]["provider"],
			json!(provider),
			"the row's own identity"
		);
		assert_eq!(claims["aal"], json!("aal1"));
		let amr = claims["amr"].as_array().unwrap();
		assert_eq!(amr.len(), 1);
		assert_eq!(amr[0]["method"], json!("token"));
		assert!(
			amr[0].get("provider").is_none(),
			"no provider's sign-in is claimed"
		);
		// The session ends with its access token.
		let conn = app.pool.get().await.unwrap();
		let row = conn
			.query_one(
				&*db::sql("select not_after is not null and not_after <= now() + interval '1 hour 1 minute' from sessions where id = $1::text::uuid"),
				&[&claims["session_id"].as_str().unwrap()],
			)
			.await
			.unwrap();
		assert!(
			row.get::<_, bool>(0),
			"{email}: the session has a near not_after"
		);
	}

	// The new layout's name answers as the old one.
	let (status, _) = ask(&app, &format!("/operator/people/{plain}/session"), &service).await;
	assert_eq!(status, 200);

	// Nothing was made by email along the way: still one row per sign-in, four in all.
	let conn = app.pool.get().await.unwrap();
	let n: i64 = conn
		.query_one(&*db::sql("select count(*) from users"), &[])
		.await
		.unwrap()
		.get(0);
	assert_eq!(n, 4);
	// Each grant is in the audit log.
	let n: i64 = conn
		.query_one(
			&*db::sql(
				"select count(*) from audit_log_entries where payload->>'action' = 'user_session_issued'",
			),
			&[],
		)
		.await
		.unwrap()
		.get(0);
	assert_eq!(n, 5);

	// Refused: a caller who is not an admin, an unknown, banned or deleted person.
	let (status, _) = ask(
		&app,
		&format!("/admin/users/{plain}/session"),
		&bearer("authenticated"),
	)
	.await;
	assert_eq!(status, 403);
	let (status, _) = ask(
		&app,
		&format!("/admin/users/{}/session", Uuid::new_v4()),
		&service,
	)
	.await;
	assert_eq!(status, 404);
	conn.execute(
		&*db::sql("update users set banned_until = now() + interval '1 day' where id = $1"),
		&[&shared_email],
	)
	.await
	.unwrap();
	let (status, body) = ask(
		&app,
		&format!("/admin/users/{shared_email}/session"),
		&service,
	)
	.await;
	assert_eq!(
		(status, body["error_code"].as_str()),
		(403, Some("user_banned")),
		"{body}"
	);
	conn.execute(
		&*db::sql("update users set deleted_at = now() where id = $1"),
		&[&plain],
	)
	.await
	.unwrap();
	let (status, _) = ask(&app, &format!("/admin/users/{plain}/session"), &service).await;
	assert_eq!(status, 404);

	drop(conn);
	app.pool.close();
	admin
		.batch_execute(&format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
		.await
		.unwrap();
}
