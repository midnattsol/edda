use super::*;

#[test]
fn all_ui_strings_are_non_empty_in_en_and_es() {
    for lang in [Language::Es, Language::En] {
        let s = strings(lang);
        for (name, value) in s.all_fields() {
            assert!(
                !value.trim().is_empty(),
                "missing or empty i18n field '{name}' for language {:?}",
                lang
            );
        }
    }
}

#[test]
fn en_and_es_have_exact_field_count_parity_and_localized_prose() {
    let en_fields = strings(Language::En).all_fields();
    let es_fields = strings(Language::Es).all_fields();
    assert_eq!(en_fields.len(), es_fields.len());
    for ((en_key, en_val), (es_key, es_val)) in en_fields.iter().zip(es_fields.iter()) {
        assert_eq!(en_key, es_key);
        assert!(!en_val.trim().is_empty());
        assert!(!es_val.trim().is_empty());
    }
    // Spot-check that newly added security/audit/modal strings are genuinely localized.
    for key in [
        "audit_title",
        "confirmation_open",
        "audit_export_confirm",
        "ssh_retry_denied",
        "launch_expired",
        "prot_host_auth_banner",
        "sec_sandbox_level",
        "pl_adapters_heading",
        "cov_enforced",
    ] {
        let en_v = en_fields.iter().find(|(k, _)| *k == key).expect(key).1;
        let es_v = es_fields.iter().find(|(k, _)| *k == key).expect(key).1;
        assert_ne!(en_v, es_v, "key '{key}' should differ between EN and ES");
    }
}

#[test]
fn language_helpers_and_input_hint_translation_work() {
    assert_eq!(Language::default(), Language::Es);
    assert_eq!(Language::Es.code(), "es");
    assert_eq!(Language::En.code(), "en");
    assert_eq!(Language::Es.label(), "Español");
    assert_eq!(Language::En.label(), "English");
    assert_eq!(Language::Es.toggle(), Language::En);
    assert_eq!(Language::En.toggle(), Language::Es);

    assert_eq!(
        translate_input_hint(InputHint::Password, Language::En),
        "Waiting for password"
    );
    assert_eq!(
        translate_input_hint(InputHint::Confirmation, Language::En),
        "Waiting for confirmation"
    );
    assert_eq!(
        translate_input_hint(InputHint::Password, Language::Es),
        "Esperando contraseña"
    );
    assert_eq!(
        translate_input_hint(InputHint::Custom("Custom prompt"), Language::En),
        "Custom prompt"
    );
}

#[test]
fn daemon_notices_only_report_actionable_states_in_the_selected_language() {
    let initial = DaemonStatus::default();
    assert_eq!(initial, DaemonStatus::Offline);
    assert!(!initial.can_terminate());
    assert!(!initial.inventory_unknown());
    for status in [DaemonStatus::Offline, DaemonStatus::Current] {
        assert!(daemon_notice(status, Language::En).is_none());
    }
    for status in [
        DaemonStatus::Unavailable,
        DaemonStatus::Incompatible,
        DaemonStatus::UnknownAttachments,
        DaemonStatus::Limited,
        DaemonStatus::Pending,
    ] {
        let es = daemon_notice(status, Language::Es).unwrap();
        let en = daemon_notice(status, Language::En).unwrap();
        assert_ne!(es, en);
    }
}
