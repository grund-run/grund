use super::*;

const KEY: [u8; 32] = [7; 32];
const T: u64 = 1_790_000_000;

#[test]
fn a_filled_honeypot_is_a_bot_whatever_the_stamp() {
    let started = stamp(&KEY, T);
    assert_eq!(
        judge(&KEY, "http://spam", &started, T + 60, 3),
        Verdict::Bot
    );
    assert_eq!(judge(&KEY, "x", "", T, 0), Verdict::Bot);
}

#[test]
fn a_form_posted_after_the_minimum_passes() {
    let started = stamp(&KEY, T);
    assert_eq!(judge(&KEY, "", &started, T + 3, 3), Verdict::Human);
    assert_eq!(judge(&KEY, "", &started, T + 3600, 3), Verdict::Human);
}

#[test]
fn a_form_posted_too_soon_is_too_fast() {
    let started = stamp(&KEY, T);
    assert_eq!(judge(&KEY, "", &started, T + 2, 3), Verdict::TooFast);
    assert_eq!(judge(&KEY, "", &started, T, 3), Verdict::TooFast);
}

#[test]
fn a_missing_forged_old_or_future_stamp_has_expired() {
    let started = stamp(&KEY, T);
    let forged = format!("{}.{}", T - 100, started.split_once('.').unwrap().1);
    assert_eq!(judge(&KEY, "", "", T, 3), Verdict::Expired);
    assert_eq!(judge(&KEY, "", &forged, T, 3), Verdict::Expired);
    assert_eq!(judge(&[8; 32], "", &started, T + 5, 3), Verdict::Expired);
    let late = T + MAX_AGE_SECONDS + 1;
    assert_eq!(judge(&KEY, "", &started, late, 3), Verdict::Expired);
    assert_eq!(
        judge(&KEY, "", &stamp(&KEY, T + 600), T, 3),
        Verdict::Expired
    );
}

#[test]
fn with_no_minimum_the_stamp_is_not_needed() {
    assert_eq!(judge(&KEY, "", "", T, 0), Verdict::Human);
}
