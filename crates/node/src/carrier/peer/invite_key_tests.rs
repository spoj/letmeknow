use super::*;

const GID: [u8; 16] = [3; 16];
const HASH: [u8; 32] = [4; 32];
const URL: &str = "https://carrier.example";
const LINK_DEADLINE: u64 = 2 * INVITE_KEY_REFRESH_MS;

fn hybrid_invite() -> SavedInviteSk {
    let seed = [5; 32];
    SavedInviteSk {
        keys: InviteKeys::Hybrid { seed, pin: hybrid::commitment(&hybrid::public_key(&seed)) },
        carrier_url: URL.to_owned(),
        expires: LINK_DEADLINE + JOIN_PENDING_TTL_MS,
        expires_local_ms: LINK_DEADLINE + JOIN_PENDING_TTL_MS,
        publication: OutboxLane::default(),
    }
}

#[test]
fn invite_rows_are_compatible_with_legacy_only_in_the_legacy_profile() {
    // Required fields of the 0.29 reader. Unknown fields are ignored, not used for profile selection.
    #[derive(Deserialize)]
    struct LegacyKeys {
        sk: [u8; 32],
        pk: [u8; 32],
    }

    let (sk, pk) = ([6u8; 32], [7u8; 32]);
    let mut legacy: SavedInviteSk = serde_json::from_value(json!({
        "sk": sk, "pk": pk, "carrier_url": URL,
        "expires": LINK_DEADLINE + JOIN_PENDING_TTL_MS,
        "expires_local_ms": LINK_DEADLINE + JOIN_PENDING_TTL_MS,
    })).unwrap();
    let parsed = serde_json::from_value::<LegacyKeys>(serde_json::to_value(&legacy).unwrap()).unwrap();
    assert_eq!(parsed.sk, [6; 32]);
    assert_eq!(parsed.pk, [7; 32]);
    assert!(matches!(legacy.keys, InviteKeys::Legacy { .. }));
    assert!(key_publication(&mut legacy, &GID, HASH, 1, 0).is_none());
    assert_eq!(legacy.key_publication_wait(1, 0), None);

    let mut saved = hybrid_invite();
    saved.publication.begin();
    let value = serde_json::to_value(&saved).unwrap();
    assert!(serde_json::from_value::<LegacyKeys>(value.clone()).is_err());
    assert!(value.get("publication").is_none());
    let restored: SavedInviteSk = serde_json::from_value(value).unwrap();
    assert!(matches!(restored.keys, InviteKeys::Hybrid { .. }));
    assert_eq!(restored.key_publication_wait(1, 0), Some(0), "restart must requeue even an in-flight upload");
}

#[test]
fn invite_key_publication_is_single_flight_public_only_and_stops_at_link_expiry() {
    let mut saved = hybrid_invite();
    let CarrierOp::Upload { upload, then } = key_publication(&mut saved, &GID, HASH, 1, 0).unwrap() else {
        panic!("expected public key upload");
    };
    assert!(matches!(then, UploadCompletion::InviteKey { gid, hash: HASH, deadline_ms: LINK_DEADLINE } if gid.as_slice() == GID));
    assert_eq!(upload.carrier_url, URL);
    let InviteKeys::Hybrid { seed, pin } = &saved.keys else { unreachable!() };
    let expected_keys = hybrid::key_keys(&GID, &HASH, pin);
    assert_eq!(upload.tag, expected_keys.tag);
    assert_eq!(upload.write_sk.verifying_key().to_bytes(), expected_keys.write_pk);
    assert_eq!(hybrid::open_key(pin, &upload.wire).unwrap(), hybrid::public_key(seed));

    // Recovery/wipe can't create two concurrent uploads. A false completion on the old store triggers a retry.
    saved.publication.rearm();
    assert!(key_publication(&mut saved, &GID, HASH, 2, 1).is_none());
    assert_eq!(saved.key_publication_wait(2, 1), None);
    saved.finish_key_publication(1, false);
    let backoff = OUTBOX_RETRY_BACKOFF_MS[0];
    assert_eq!(saved.key_publication_wait(2, 1), Some(backoff));
    assert!(key_publication(&mut saved, &GID, HASH, backoff + 1, backoff).is_none());
    let retry_at = backoff + 1;
    let CarrierOp::Upload { upload: retry, .. } = key_publication(&mut saved, &GID, HASH, retry_at + 1, retry_at).unwrap() else {
        panic!("expected retry upload");
    };
    assert_eq!(retry.wire, upload.wire);
    saved.finish_key_publication(retry_at, true);
    assert_eq!(saved.key_publication_wait(retry_at + 1, retry_at), Some(INVITE_KEY_REFRESH_MS));
    assert_eq!(saved.key_publication_wait(LINK_DEADLINE - 1, retry_at), None);
    let mut wiped = saved.clone();
    wiped.publication.refresh_by(retry_at + 2_000);
    wiped.publication.refresh_by(retry_at + 2_500);
    assert_eq!(wiped.key_publication_wait(1, retry_at), Some(2_000));
    wiped.finish_key_publication(retry_at + 2_000, false);
    wiped.finish_key_publication(retry_at + 4_000, false);
    wiped.publication.refresh_by(retry_at + 6_000);
    assert_eq!(wiped.key_publication_wait(1, retry_at + 4_000), Some(OUTBOX_RETRY_BACKOFF_MS[1]));
    let refresh_at = retry_at + INVITE_KEY_REFRESH_MS;
    assert!(key_publication(&mut saved, &GID, HASH, refresh_at + 1, refresh_at).is_some());

    // The invite key still exists for re-replies, but isn't re-published, even after a carrier wipe.
    saved.finish_key_publication(refresh_at, false);
    saved.publication.rearm();
    assert!(!saved.is_expired(LINK_DEADLINE));
    assert_eq!(saved.key_publication_wait(LINK_DEADLINE, LINK_DEADLINE), None);
    assert!(key_publication(&mut saved, &GID, HASH, LINK_DEADLINE, LINK_DEADLINE).is_none());
}
