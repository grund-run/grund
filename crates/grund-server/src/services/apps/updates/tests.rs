use super::*;

#[test]
fn a_failed_check_cannot_approve_an_earlier_partial_candidate() {
    let input = ApplyImageUpdate {
        base_release: 7,
        base_digest: format!("sha256:{}", "a".repeat(64)),
        target_reference: "example/app:1".into(),
        target_digest: format!("sha256:{}", "b".repeat(64)),
        request_id: "approval".into(),
        source: ReleaseSource::Api,
    };
    let mut update = ImageUpdate::not_checked(7, "example/app:1".into(), input.base_digest.clone());
    update.candidates.push(UpdateCandidate {
        reference: input.target_reference.clone(),
        digest: input.target_digest.clone(),
        kind: grund_domain::app::updates::CandidateKind::Tag,
        label: "Same tag".into(),
    });
    update.state = UpdateState::Available;
    assert!(input.candidate(&update).is_ok());
    for state in [
        UpdateState::Error,
        UpdateState::NotChecked,
        UpdateState::Current,
        UpdateState::Pinned,
    ] {
        update.state = state;
        assert!(matches!(
            input.candidate(&update),
            Err(AppsError::UpdateNotOffered)
        ));
    }
}
