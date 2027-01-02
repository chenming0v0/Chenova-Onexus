// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use ed25519_dalek::SigningKey;
use sqlx::Connection;

#[tokio::test]
async fn session_creation_binds_account_and_current_device_code() {
    let mut db = SqliteConnection::connect("sqlite::memory:").await.unwrap();
    for migration in [
        include_str!("../../migrations/0001_init.sql"),
        include_str!("../../migrations/0002_transport_identity.sql"),
        include_str!("../../migrations/0003_session_grant.sql"),
        include_str!("../../migrations/0004_media_lease.sql"),
        include_str!("../../migrations/0005_pairing_credentials.sql"),
        include_str!("../../migrations/0006_device_verification.sql"),
        include_str!("../../migrations/0007_qr_login.sql"),
        include_str!("../../migrations/0008_device_assist.sql"),
        include_str!("../../migrations/0009_session_routes.sql"),
        include_str!("../../migrations/0010_account_refresh.sql"),
        include_str!("../../migrations/0011_assist_id.sql"),
        include_str!("../../migrations/0012_assist_custom.sql"),
    ] {
        sqlx::raw_sql(migration).execute(&mut db).await.unwrap();
    }
    sqlx::query("INSERT INTO accounts(account_id,username,password_hash,created_at) VALUES('a','owner_a','unused',0),('b','owner_b','unused',0)").execute(&mut db).await.unwrap();
    let mut ids = Vec::new();
    for (index, (account, code)) in [
        ("a", "AAAAAAAA01"),
        ("a", "AAAAAAAA02"),
        ("b", "BBBBBBBB01"),
    ]
    .into_iter()
    .enumerate()
    {
        let key = SigningKey::from_bytes(&[index as u8 + 1; 32])
            .verifying_key()
            .to_bytes();
        let id = crypto::device_id(&key);
        sqlx::query("INSERT INTO devices(device_id,account_id,public_key,display_name,platform,created_at,verification_code,lease_expires_at,listening_until) VALUES(?,?,?,'host','windows',0,?,500,500)")
            .bind(&id).bind(account).bind(crypto::b64(&key)).bind(code).execute(&mut db).await.unwrap();
        ids.push(id);
    }
    let principal = Principal {
        account: "a".into(),
        device: Some(ids[0].clone()),
        token_hash: String::new(),
    };
    let request = |mut target: Value| {
        target["wire_version"] = json!("ornova/0.2");
        target["requested_grant"] = json!("media_session");
        target
    };
    for (target, status) in [
        (json!({"target_device_id":ids[2]}), 404),
        (json!({"target_device_code":"BBBBBBBB01"}), 400),
        (
            json!({"target_username":"owner_a","target_device_code":"BBBBBBBB01"}),
            401,
        ),
        (
            json!({"target_username":"owner_b","target_device_code":"AAAAAAAA02"}),
            401,
        ),
    ] {
        assert_eq!(
            create(
                &mut db,
                &principal,
                &request(target),
                &crypto::id().unwrap(),
                100
            )
            .await
            .unwrap_err()
            .status,
            status
        );
    }
    let direct = create(
        &mut db,
        &principal,
        &request(json!({"target_device_id":ids[1]})),
        &crypto::id().unwrap(),
        100,
    )
    .await
    .unwrap();
    assert_eq!(direct["state"], "accepted");
    assert!(direct.get("authorization_method").is_none());
    let guest = Principal {
        account: "b".into(),
        device: Some(ids[2].clone()),
        token_hash: String::new(),
    };
    let invitation = super::super::assist::issue(&mut db, &guest, &ids[2], &json!({}), 100)
        .await
        .unwrap();
    let public_id = invitation["assist_id"].as_str().unwrap();
    assert_eq!(public_id.len(), 9);
    assert!(public_id.bytes().all(|b| b.is_ascii_digit()));
    let renewed = super::super::assist::issue(
        &mut db,
        &guest,
        &ids[2],
        &json!({"custom_code":"TestCode42"}),
        101,
    )
    .await
    .unwrap();
    assert_eq!(renewed["assist_id"], public_id);
    let proof =
        json!({"target_assist_id":public_id,"target_device_code":renewed["verification_code"]});
    let verified = super::super::assist::issue(&mut db, &principal, &ids[0], &proof, 101)
        .await
        .unwrap();
    assert_eq!(verified["verified"], true);
    let custom = json!({"target_assist_id":public_id,"target_device_code":"TestCode42"});
    let checked = super::super::assist::issue(&mut db, &principal, &ids[0], &custom, 101)
        .await
        .unwrap();
    assert_eq!(checked["verified"], true);
    let assisted = create(
        &mut db,
        &principal,
        &request(
            json!({"target_assist_id":public_id,"target_device_code":renewed["verification_code"]}),
        ),
        &crypto::id().unwrap(),
        100,
    )
    .await
    .unwrap();
    assert_eq!(assisted["state"], "accepted");
    assert_eq!(assisted["authorization_method"], "account_device_code");
    assert_eq!(assisted["target"]["device_id"], ids[2]);
}
