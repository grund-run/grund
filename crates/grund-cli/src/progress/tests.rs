use super::*;
use crate::{context::Global, error::Code};

fn context(format: Format, interactive: bool) -> Ctx {
    Ctx {
        global: Global::default(),
        format,
        stdin: None,
        interactive,
    }
}

#[tokio::test]
async fn structured_output_never_emits_progress_even_with_verbose_and_a_terminal() {
    for format in [Format::Json, Format::Yaml] {
        let progress = Progress::configured(&context(format, true), false, true, false);
        let mut diagnostics = Vec::new();
        progress
            .step_to(
                "Checking release",
                "Check connectivity.",
                async { Ok(()) },
                &mut diagnostics,
            )
            .await
            .unwrap();
        assert!(diagnostics.is_empty());
        let error = progress
            .step_to(
                "Checking release",
                "Check connectivity.",
                async { Err::<(), _>(CliError::new(Code::Unavailable, "release unavailable")) },
                &mut diagnostics,
            )
            .await
            .unwrap_err();
        assert_eq!(error.code, Code::Unavailable);
        assert!(error.hint.is_empty());
        assert!(diagnostics.is_empty());
    }
}

#[tokio::test]
async fn only_verbose_text_exposes_technical_failure_details() {
    for verbose in [false, true] {
        let progress = Progress::configured(&context(Format::Text, false), true, verbose, false);
        let mut diagnostics = Vec::new();
        let result = progress
            .step_to(
                "Checking server",
                "Run sudo grund server doctor.",
                async { Err::<(), _>(CliError::new(Code::Failed, "technical-check-detail")) },
                &mut diagnostics,
            )
            .await;
        assert!(result.is_err());
        assert_eq!(
            String::from_utf8(diagnostics)
                .unwrap()
                .contains("technical-check-detail"),
            verbose
        );
    }
}

#[tokio::test]
async fn unattended_steps_are_plain_and_do_not_expose_result_or_error_details() {
    for (interactive, yes) in [(false, false), (true, true)] {
        let progress = Progress::configured(&context(Format::Text, interactive), yes, false, false);
        let mut diagnostics = Vec::new();
        let secret = "https://localhost/setup?token=private";
        progress
            .step_to(
                "Preparing server",
                "Check Docker.",
                async { Ok(secret) },
                &mut diagnostics,
            )
            .await
            .unwrap();
        progress
            .step_to(
                "Starting server",
                "Run sudo systemctl start docker.",
                async {
                    Err::<(), _>(CliError::new(
                        Code::Failed,
                        "technical private subprocess detail",
                    ))
                },
                &mut diagnostics,
            )
            .await
            .unwrap_err();
        let text = String::from_utf8(diagnostics).unwrap();
        assert!(text.is_ascii());
        assert!(!text.contains('\x1b'));
        assert!(!text.contains('\r'));
        assert!(!text.contains(secret));
        assert!(!text.contains("technical private"));
        assert!(text.contains("Run sudo systemctl start docker."));
    }
}

#[test]
fn summaries_print_owner_capabilities_once_and_unattended_text_stays_plain() {
    let secret = "http://localhost:8080/setup?token=one-real-link";
    for interactive in [false, true] {
        let progress =
            Progress::configured(&context(Format::Text, interactive), false, false, true);
        let text = progress.summary(
            "grund is ready",
            &[("Open", secret), ("Next", "Create your owner account")],
        );
        assert_eq!(text.matches(secret).count(), 1);
        assert!(!text.contains('\x1b'));
        if !interactive {
            assert!(text.is_ascii());
        }
    }
}

#[test]
fn concise_failures_preserve_recovery_and_structured_errors_keep_their_details() {
    let mut original = CliError::new(Code::Conflict, "technical filesystem diagnostic")
        .hint("Restore the complete backup before restarting.");
    original.reason = "underlying technical reason".to_owned();
    for format in [Format::Text, Format::Json, Format::Yaml] {
        for verbose in [false, true] {
            let progress = Progress::configured(&context(format, false), true, verbose, false);
            let error = progress.failure(original.clone(), "Server update", "Check Docker.");
            assert_eq!(error.code, original.code);
            assert_eq!(error.hint, original.hint);
            if format != Format::Text || verbose {
                assert_eq!(error.json(), original.json());
            } else {
                assert!(!error.text().contains("technical"));
                assert!(error.text().contains(&original.hint));
            }
        }
    }
}
