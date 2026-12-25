use super::*;

#[test]
fn plain_copy_precedes_the_separate_llm_action_in_both_languages() {
    let kb = KeybindingsConfig {
        copy: "alt+c".into(),
        ..Default::default()
    };
    for (lang, query) in [(Language::En, "copy"), (Language::Es, "copiar")] {
        let mut st = PaletteState::new_for_lang(&kb, lang);
        st.input.insert_str(query);
        st.refilter();
        assert!(matches!(st.selected_action(), Some(PaletteAction::Copy)));
        assert_eq!(st.entries[st.filtered[0]].hint.as_ref(), "Alt+C");
        assert!(st.move_selection(1, false));
        assert!(matches!(
            st.selected_action(),
            Some(PaletteAction::CopyForLlm)
        ));
    }
}

#[test]
fn palette_uses_dynamic_keybindings_and_caches_filter() {
    let kb = KeybindingsConfig {
        new_tab: "alt+t".to_owned(),
        ..Default::default()
    };
    let mut st = PaletteState::new(&kb);
    assert!(st.entries.iter().any(|e| e.hint.as_ref() == "Alt+T"));

    st.input.insert_str("alt+t");
    st.refilter();
    assert_eq!(st.filtered.len(), 1);
    assert!(matches!(st.selected_action(), Some(PaletteAction::NewTab)));

    st.input.clear();
    st.refilter();
    assert_eq!(st.filtered.len(), st.entries.len());
    assert!(st.move_selection(-1, true));
    assert_eq!(st.selected, st.entries.len() - 1);
}

#[test]
fn palette_localizes_entries_for_en_and_es() {
    let kb = KeybindingsConfig::default();
    let paste_snippet = [SnippetConfig {
        name: "Deploy".to_owned(),
        text: "echo deploy".to_owned(),
        run: false,
        category: None,
    }];
    let en = PaletteState::new_for_lang_with_snippets(&kb, Language::En, &paste_snippet);
    let es = PaletteState::new_for_lang_with_snippets(&kb, Language::Es, &paste_snippet);
    assert!(
        PaletteState::new_for_lang(&kb, Language::Es)
            .entries
            .iter()
            .any(|e| e.label.as_ref() == "Nueva pestaña")
    );

    assert!(en.entries.iter().any(|e| e.label.as_ref() == "New tab"));
    assert!(
        en.entries
            .iter()
            .any(|e| e.label.as_ref().starts_with("Theme: "))
    );
    assert!(en.entries.iter().any(
        |e| matches!(e.action, PaletteAction::RunSnippet(_)) && e.hint.as_ref() == "paste"
    ));
    assert!(
        es.entries
            .iter()
            .any(|e| e.label.as_ref() == "Nueva pestaña")
    );
    assert!(
        es.entries
            .iter()
            .any(|e| e.label.as_ref().starts_with("Tema: "))
    );
    assert!(es.entries.iter().any(
        |e| matches!(e.action, PaletteAction::RunSnippet(_)) && e.hint.as_ref() == "pegar"
    ));
    assert!(!es.entries.iter().any(
        |e| matches!(e.action, PaletteAction::RunSnippet(_)) && e.hint.as_ref() == "paste"
    ));

    for st in [&en, &es] {
        assert!(st.entries.iter().any(|e| matches!(
            e.action,
            PaletteAction::SetLanguage(Language::En)
        ) && e.label.as_ref() == "Language: English"));
        assert!(st.entries.iter().any(|e| matches!(
            e.action,
            PaletteAction::SetLanguage(Language::Es)
        ) && e.label.as_ref() == "Idioma: Español"));
    }
}
