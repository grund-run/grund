use std::{
    any::Any,
    collections::HashMap,
    sync::{Arc, Mutex},
};

const CAPACITY: usize = 1024;
const BUDGET: usize = 64 << 20;

struct Entry {
    version: i64,
    weight: usize,
    state: Arc<dyn Any + Send + Sync>,
    used: u64,
}

#[derive(Default)]
struct Inner {
    entries: HashMap<String, Entry>,
    weight: usize,
    clock: u64,
}

#[derive(Default)]
pub(super) struct States {
    inner: Mutex<Inner>,
}

pub(super) struct Remembered<A> {
    pub state: A,
    pub version: i64,
    pub weight: usize,
}

impl States {
    pub(super) fn get<A: Clone + 'static>(&self, stream: &str, head: i64) -> Option<Remembered<A>> {
        let (state, version, weight) = {
            let mut inner = self.inner.lock().ok()?;
            inner.clock += 1;
            let clock = inner.clock;
            let entry = inner.entries.get_mut(stream)?;
            if entry.version > head {
                return None;
            }
            entry.used = clock;
            (Arc::clone(&entry.state), entry.version, entry.weight)
        };
        let state = state.downcast_ref::<A>()?.clone();
        Some(Remembered {
            state,
            version,
            weight,
        })
    }

    pub(super) fn put<A: Send + Sync + 'static>(&self, stream: &str, remembered: Remembered<A>) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        let inner = &mut *inner;
        let newer = inner
            .entries
            .get(stream)
            .is_some_and(|e| e.version > remembered.version);
        if newer || remembered.weight > BUDGET / 4 {
            return;
        }
        inner.clock += 1;
        let entry = Entry {
            version: remembered.version,
            weight: remembered.weight,
            state: Arc::new(remembered.state),
            used: inner.clock,
        };
        inner.weight += entry.weight;
        if let Some(old) = inner.entries.insert(stream.to_owned(), entry) {
            inner.weight -= old.weight;
        }
        while inner.entries.len() > CAPACITY || inner.weight > BUDGET {
            evict(inner);
        }
    }
}

fn evict(inner: &mut Inner) {
    let oldest = inner
        .entries
        .iter()
        .min_by_key(|(_, entry)| entry.used)
        .map(|(stream, _)| stream.clone());
    if let Some(old) = oldest.and_then(|stream| inner.entries.remove(&stream)) {
        inner.weight -= old.weight;
    }
}

#[cfg(test)]
#[path = "states_tests.rs"]
mod tests;
