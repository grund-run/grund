use std::sync::Mutex;

use super::*;

struct Recorder(Mutex<Vec<(String, bool)>>);

impl Deletion for Recorder {
    type Target<'a> = &'a str;
    type Done = ();
    type Error = ();

    async fn delete_with(&self, target: Self::Target<'_>, delete_volumes: bool) -> Result<(), ()> {
        let mut calls = self.0.lock().expect("recorder lock");
        calls.push((target.to_owned(), delete_volumes));
        Ok(())
    }
}

#[tokio::test]
async fn a_plain_delete_keeps_the_reclaim_policy_and_delete_with_passes_the_flag() {
    let recorder = Recorder(Mutex::default());
    recorder.delete("shop").await.expect("delete");
    recorder
        .delete_with("shop", true)
        .await
        .expect("delete_with");
    let calls = recorder.0.lock().expect("recorder lock").clone();
    assert_eq!(calls, [("shop".into(), false), ("shop".into(), true)]);
}
