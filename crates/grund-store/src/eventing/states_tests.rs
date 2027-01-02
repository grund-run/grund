use super::*;

fn put(states: &States, stream: &str, version: i64, state: String) {
    let weight = state.len();
    states.put(
        stream,
        Remembered {
            state,
            version,
            weight,
        },
    );
}

fn get(states: &States, stream: &str, head: i64) -> Option<(String, i64)> {
    states
        .get::<String>(stream, head)
        .map(|r| (r.state, r.version))
}

#[test]
fn a_state_is_reused_only_at_or_below_the_head_read() {
    let states = States::default();
    put(&states, "s", 5, "v5".into());
    assert_eq!(get(&states, "s", 5), Some(("v5".into(), 5)));
    assert_eq!(get(&states, "s", 9), Some(("v5".into(), 5)));
    assert_eq!(get(&states, "s", 4), None, "never newer than the head");
    assert!(states.get::<u32>("s", 5).is_none(), "never another type");
    assert_eq!(get(&states, "t", 5), None);
}

#[test]
fn an_older_state_never_replaces_a_newer_one() {
    let states = States::default();
    put(&states, "s", 7, "v7".into());
    put(&states, "s", 6, "v6".into());
    assert_eq!(get(&states, "s", 7), Some(("v7".into(), 7)));
    put(&states, "s", 8, "v8".into());
    assert_eq!(get(&states, "s", 8), Some(("v8".into(), 8)));
}

#[test]
fn the_least_recently_used_stream_goes_first_when_full() {
    let states = States::default();
    for n in 0..CAPACITY {
        put(&states, &format!("s{n}"), 1, String::new());
    }
    assert!(get(&states, "s0", 1).is_some());
    put(&states, "new", 1, String::new());
    assert!(get(&states, "s0", 1).is_some(), "just used");
    assert!(get(&states, "s1", 1).is_none(), "least recently used");
    assert!(get(&states, "new", 1).is_some());
}

#[test]
fn the_remembered_states_stay_within_the_byte_budget() {
    let states = States::default();
    let big = "x".repeat(BUDGET / 4);
    for n in 0..5 {
        put(&states, &format!("s{n}"), 1, big.clone());
    }
    assert!(get(&states, "s0", 1).is_none(), "evicted for space");
    assert!(get(&states, "s4", 1).is_some());
    assert_eq!(states.inner.lock().unwrap().weight, BUDGET);
    put(&states, "huge", 1, "x".repeat(BUDGET / 4 + 1));
    assert!(get(&states, "huge", 1).is_none(), "too large to remember");
}
