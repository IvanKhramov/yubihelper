//! The built-in dialogs, driven without a window.

use eframe::egui::{self, Event, Key, Modifiers};
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use std::cell::Cell;
use std::rc::Rc;
use yubihelper::i18n::Lang;
use yubihelper::tags::ALPHABET;
use yubihelper::ui::{Kind, Outcome, State, View, draw, measure, with_emoji_font};
use zeroize::Zeroizing;

const TOUCH_BODY: &str = "Коснись ключа, чтобы разрешить подпись.\n\
    На касание около 14 с. После «Отмены» ключ занят, пока это время не выйдет.\n\
    \n\
    Метка: 🐢 🍌 🔑\n\
    Кто:  ssh db (pid 41202)\n\
    \x20     ← bash (pid 40977)\n\
    Куда: root@db.example.com\n\
    \x20     ВНИМАНИЕ: host key SHA256:abc нет в known_hosts\n\
    Ключ: YubiKey #12345678 PIV 9a (SHA256:def)";

const PIN_BODY: &str = "Введите PIN для ключа YubiKey #12345678 PIV 9a (YubiKey #12345678).\n\
    ВНИМАНИЕ: неверный PIN, осталось попыток: 2\n\
    \n\
    Метка: 🐢 🍌 🔑\n\
    Кто:  ssh db (pid 41202)\n\
    Куда: root@<имя скрыто хэшем>\n\
    Ключ: YubiKey #12345678 PIV 9a (SHA256:def)";

fn view(kind: Kind) -> View {
    View {
        title: "yubihelper".to_string(),
        kind,
        body: match kind {
            Kind::Touch | Kind::Confirm | Kind::Notice => TOUCH_BODY,
            Kind::Pin => PIN_BODY,
        }
        .to_string(),
        mark: Some("🐢 🍌 🔑".to_string()),
        lang: Lang::Ru,
        touch_confirm: false,
    }
}

/// Width of the window: the content and its margins.
const WIDTH: f32 = 676.0;

fn dialog(kind: Kind) -> Harness<'static, State> {
    sized(view(kind), [WIDTH, 420.0])
}

/// The harness keeps a margin of its own around what it shows; a real
/// window has none.
const HARNESS_MARGIN: f32 = 8.0;

/// The dialog in a window of the given size.
fn sized(view: View, size: [f32; 2]) -> Harness<'static, State> {
    watched(view, size).0
}

/// The same, with the size the dialog last asked for.
fn watched(view: View, size: [f32; 2]) -> (Harness<'static, State>, Rc<Cell<egui::Vec2>>) {
    let asked = Rc::new(Cell::new(egui::Vec2::ZERO));
    let seen = asked.clone();
    let harness = Harness::builder()
        .with_size(egui::Vec2::from(size) + egui::Vec2::splat(2.0 * HARNESS_MARGIN))
        .build_ui_state(
            move |ui, state| seen.set(draw(ui, &view, state)),
            State::default(),
        );
    (harness, asked)
}

/// Where a window of the given size is in the harness.
fn window(size: [f32; 2]) -> egui::Rect {
    egui::Rect::from_min_size(egui::Pos2::new(HARNESS_MARGIN, HARNESS_MARGIN), size.into())
}

fn press(harness: &mut Harness<'_, State>, key: Key) {
    harness.key_press(key);
    harness.run();
}

fn type_text(harness: &mut Harness<'_, State>, text: &str) {
    harness.event(Event::Text(text.to_string()));
    harness.run();
}

fn pin(text: &str) -> Option<Outcome> {
    Some(Outcome::Pin(Zeroizing::new(text.to_string())))
}

#[test]
fn outcome_of_the_pin_dialog_does_not_show_the_pin_when_printed() {
    assert!(!format!("{:?}", pin("123456")).contains("123456"));
}

#[test]
fn touch_dialog_is_cancelled_by_its_button() {
    let mut harness = dialog(Kind::Touch);
    assert_eq!(harness.state().outcome, None);
    harness.get_by_label("Отмена").click();
    harness.run();
    assert_eq!(harness.state().outcome, Some(Outcome::Cancelled));
}

#[test]
fn touch_dialog_is_cancelled_by_escape_and_by_nothing_else_on_the_keyboard() {
    let mut harness = dialog(Kind::Touch);
    type_text(&mut harness, "123456");
    press(&mut harness, Key::Enter);
    press(&mut harness, Key::Space);
    assert_eq!(harness.state().outcome, None);
    press(&mut harness, Key::Escape);
    assert_eq!(harness.state().outcome, Some(Outcome::Cancelled));
}

#[test]
fn touch_dialog_has_no_way_to_approve() {
    let harness = dialog(Kind::Touch);
    assert!(harness.query_by_label("OK").is_none());
}

#[test]
fn touch_dialog_offers_mute_15m_for_git_fetch_and_renders_cert() {
    let fetch_body = "Touch the key to allow the signature.\n\
        About 15 s to touch.\n\
        \n\
        Who:   /usr/bin/ssh git@git.example.com git-upload-pack 'team/app.git' (pid 101)\n\
        \x20      ← git ls-remote origin HEAD (pid 100)\n\
        \x20      ← ide-helper (pid 99)\n\
        Where: git@git.example.com\n\
        Cert:  alice (7h 45m)\n\
        Key:   YubiKey #12345678 PIV 9a (SHA256:def)";
    let mut harness = sized(
        View {
            title: "YubiKey: touch the key".to_string(),
            kind: Kind::Touch,
            body: fetch_body.to_string(),
            mark: None,
            lang: Lang::En,
            touch_confirm: false,
        },
        [WIDTH, 420.0],
    );
    harness.run();
    assert!(
        harness
            .query_by_label_contains("cert: alice (7h 45m)")
            .is_some()
    );
    harness.get_by_label("Mute 15m").click();
    harness.run();
    assert_eq!(harness.state().outcome, Some(Outcome::Snoozed));

    // Git push must NOT offer Mute 15m.
    let push_body = fetch_body.replace("git-upload-pack", "git-receive-pack");
    let mut push_harness = sized(
        View {
            title: "YubiKey: touch the key".to_string(),
            kind: Kind::Touch,
            body: push_body,
            mark: None,
            lang: Lang::En,
            touch_confirm: false,
        },
        [WIDTH, 420.0],
    );
    push_harness.run();
    assert!(push_harness.query_by_label("Mute 15m").is_none());
}

#[test]
fn dialog_renders_next_hop_destination_for_jump_hosts() {
    let jump_body = "Touch the key to allow the signature.\n\
        About 15 s to touch.\n\
        \n\
        Who:   ssh bastion.example.com -W 10.12.0.109:22 (pid 101)\n\
        \x20      ← ssh prod-app.vm-01 -A (pid 100)\n\
        Where: alice@bastion.example.com (198.51.100.10)\n\
        Next:  prod-app.vm-01 (10.12.0.109)\n\
        Key:   YubiKey #12345678 PIV 9a (SHA256:def)";
    let mut harness = sized(
        View {
            title: "YubiKey: touch the key".to_string(),
            kind: Kind::Touch,
            body: jump_body.to_string(),
            mark: None,
            lang: Lang::En,
            touch_confirm: false,
        },
        [WIDTH, 420.0],
    );
    harness.run();
    assert!(
        harness
            .query_by_label_contains("-> prod-app.vm-01 (10.12.0.109)")
            .is_some()
    );
}

#[test]
fn confirm_dialog_focuses_cancel_ignores_early_enter_and_requires_tab_to_allow() {
    use std::time::Duration;
    use yubihelper::ui::CONFIRM_ENTER_GRACE;

    let body = "Allow this signature?\n\
        \n\
        Who:   ssh db.example.com (pid 42)\n\
        Where: alice@db.example.com\n\
        Key:   id_ed25519_work (SHA256:abc)";
    let make = || View {
        title: "SSH key: confirm".to_string(),
        kind: Kind::Confirm,
        body: body.to_string(),
        mark: None,
        lang: Lang::En,
        touch_confirm: false,
    };

    // Clicking Allow always works immediately.
    let mut harness = sized(make(), [WIDTH, 420.0]);
    harness.run();
    harness.get_by_label("Allow").click();
    harness.run();
    assert_eq!(harness.state().outcome, Some(Outcome::Allowed));

    // Immediate Enter (within 500 ms grace) and Space do nothing.
    let mut harness = sized(make(), [WIDTH, 420.0]);
    harness.run();
    press(&mut harness, Key::Enter);
    press(&mut harness, Key::Space);
    assert_eq!(harness.state().outcome, None);

    // After grace, Enter activates the default focus (Cancel).
    harness.state_mut().opened_at -= CONFIRM_ENTER_GRACE + Duration::from_millis(50);
    press(&mut harness, Key::Enter);
    assert_eq!(harness.state().outcome, Some(Outcome::Cancelled));

    // Tab moves focus to Allow; Enter after grace approves.
    let mut harness = sized(make(), [WIDTH, 420.0]);
    harness.run();
    harness.state_mut().opened_at -= CONFIRM_ENTER_GRACE + Duration::from_millis(50);
    press(&mut harness, Key::Tab);
    assert!(harness.state().confirm_focus_allow);
    press(&mut harness, Key::Enter);
    assert_eq!(harness.state().outcome, Some(Outcome::Allowed));

    // Escape cancels immediately even during the grace window.
    let mut harness = sized(make(), [WIDTH, 420.0]);
    harness.run();
    press(&mut harness, Key::Escape);
    assert_eq!(harness.state().outcome, Some(Outcome::Cancelled));
}

#[test]
fn notice_dialog_renders_expired_certificate_and_closes_on_ok() {
    let view = View {
        title: "YubiKey: notice".to_string(),
        kind: Kind::Notice,
        body: "User certificate has expired.\n\
            \n\
            Cert:  alice\n\
            WARNING: /home/alice/.ssh/id_yubikey-cert.pub\n\
            Key:   YubiKey #12345678 PIV 9a"
            .to_string(),
        mark: None,
        lang: Lang::En,
        touch_confirm: false,
    };
    let size = measure(&view, None);
    let mut harness = sized(view, size.into());
    harness.run();
    harness.get_by_label("User certificate has expired.");
    harness.get_by_label("OK").click();
    harness.run();
    assert_eq!(harness.state().outcome, Some(Outcome::Cancelled));
}

#[test]
fn confirm_dialog_with_touch_confirm_shows_touch_heading_and_countdown() {
    let body = "Allow this signature?\n\
        \n\
        Who:   ssh db.example.com (pid 42)\n\
        Where: alice@db.example.com\n\
        Key:   id_ed25519_work (SHA256:abc)";
    let view = View {
        title: "SSH key: confirm".to_string(),
        kind: Kind::Confirm,
        body: body.to_string(),
        mark: None,
        lang: Lang::En,
        touch_confirm: true,
    };
    let size = measure(&view, None);
    let mut harness = sized(view, size.into());
    harness.state_mut().remaining_secs = Some(11.4);
    harness.run();
    harness.get_by_label("Touch YubiKey or click Allow (12 s)");
    harness.get_by_label("Allow");
    harness.get_by_label("Cancel");
}

#[test]
fn typed_pin_is_returned_on_enter() {
    let mut harness = dialog(Kind::Pin);
    type_text(&mut harness, "123456");
    assert_eq!(harness.state().outcome, None);
    press(&mut harness, Key::Enter);
    assert_eq!(harness.state().outcome, pin("123456"));
}

#[test]
fn typed_pin_is_returned_by_the_ok_button() {
    let mut harness = dialog(Kind::Pin);
    type_text(&mut harness, "12345678");
    harness.get_by_label("OK").click();
    harness.run();
    assert_eq!(harness.state().outcome, pin("12345678"));
}

#[test]
fn pin_shorter_than_six_characters_cannot_be_sent() {
    let mut harness = dialog(Kind::Pin);
    type_text(&mut harness, "12345");
    press(&mut harness, Key::Enter);
    harness.get_by_label("OK").click();
    harness.run();
    assert_eq!(harness.state().outcome, None);
}

#[test]
fn pin_stops_at_eight_characters() {
    let mut harness = dialog(Kind::Pin);
    type_text(&mut harness, "123456789");
    type_text(&mut harness, "0");
    press(&mut harness, Key::Enter);
    assert_eq!(harness.state().outcome, pin("12345678"));
}

#[test]
fn backspace_removes_the_last_character() {
    let mut harness = dialog(Kind::Pin);
    type_text(&mut harness, "1234569");
    press(&mut harness, Key::Backspace);
    press(&mut harness, Key::Enter);
    assert_eq!(harness.state().outcome, pin("123456"));
}

#[test]
fn pin_dialog_is_cancelled_by_escape_or_its_button() {
    let mut harness = dialog(Kind::Pin);
    type_text(&mut harness, "123456");
    press(&mut harness, Key::Escape);
    assert_eq!(harness.state().outcome, Some(Outcome::Cancelled));

    let mut harness = dialog(Kind::Pin);
    type_text(&mut harness, "123456");
    harness.get_by_label("Отмена").click();
    harness.run();
    assert_eq!(harness.state().outcome, Some(Outcome::Cancelled));
}

#[test]
fn typed_pin_is_not_shown() {
    let mut harness = dialog(Kind::Pin);
    // Digits that the text of the dialog does not have.
    type_text(&mut harness, "987650");
    assert!(harness.query_by_label_contains("987650").is_none());
    assert!(harness.query_by_label("●●●●●●").is_some());
    // A control key held while typing is not part of the PIN.
    harness.key_press_modifiers(Modifiers::CTRL, Key::A);
    harness.run();
    press(&mut harness, Key::Enter);
    assert_eq!(harness.state().outcome, pin("987650"));
}

#[test]
fn dialog_takes_only_the_room_its_content_needs() {
    for kind in [Kind::Touch, Kind::Pin] {
        let view = View {
            title: String::new(),
            kind,
            body: "Заголовок.\nКто:  ssh db (pid 41202)".to_string(),
            mark: None,
            lang: Lang::Ru,
            touch_confirm: false,
        };
        // Much more room than two lines and a row of buttons need.
        let (mut harness, size) = watched(view, [WIDTH, 600.0]);
        harness.run();
        assert_eq!(size.get().x, WIDTH, "{kind:?}");
        assert!(size.get().y < 260.0, "{kind:?}: {:?}", size.get());
    }
}

/// The dialog has a title bar of its own, with the title and nothing to
/// press but the cross, which is one more way to cancel.
#[test]
fn own_title_bar_has_the_title_and_only_closes() {
    for kind in [Kind::Touch, Kind::Pin] {
        let mut harness = dialog(kind);
        harness.run();
        let title = harness.get_by_label("yubihelper").rect();
        let close = harness.get_by_label("Закрыть").rect();
        let text_top = harness.get_by_label("🐢 🍌 🔑").rect().top();
        assert!(
            title.bottom() <= text_top && close.bottom() <= text_top,
            "{kind:?}"
        );
        let buttons = harness
            .query_all_by_role(egui::accesskit::Role::Button)
            .count();
        let expected = match kind {
            // The cross and «Отмена» (or «OK» on Notice).
            Kind::Touch | Kind::Notice => 2,
            // And «OK» / «Разрешить».
            Kind::Pin | Kind::Confirm => 3,
        };
        assert_eq!(buttons, expected, "{kind:?}");
        harness.get_by_label("Закрыть").click();
        harness.run();
        assert_eq!(
            harness.state().outcome,
            Some(Outcome::Cancelled),
            "{kind:?}"
        );
    }
}

/// A window lower than its content must still show the controls: the window
/// system, not the program, has the last word on the size of a window.
#[test]
fn controls_stay_in_a_window_too_small_for_the_text() {
    for kind in [Kind::Touch, Kind::Pin] {
        let size = [WIDTH, 150.0];
        let mut harness = sized(view(kind), size);
        harness.run();
        let window = window(size);
        let mut controls = vec!["Отмена"];
        if kind == Kind::Pin {
            controls.extend(["OK", "PIN: от 6 до 8 символов"]);
        }
        for label in controls {
            let rect = harness.get_by_label(label).rect();
            assert!(
                window.contains_rect(rect),
                "{kind:?}: «{label}» at {rect:?}"
            );
        }
        harness.get_by_label("Отмена").click();
        harness.run();
        assert_eq!(
            harness.state().outcome,
            Some(Outcome::Cancelled),
            "{kind:?}"
        );
    }
}

/// What the dialog asks for depends on its content, not on the window it
/// happens to be in: otherwise a window of a wrong size would stay that way.
#[test]
fn size_asked_for_does_not_depend_on_the_window() {
    for kind in [Kind::Touch, Kind::Pin] {
        let asked = |height: f32| {
            let (mut harness, size) = watched(view(kind), [WIDTH, height]);
            harness.run();
            size.get()
        };
        let (small, tall) = (asked(150.0), asked(650.0));
        assert_eq!(small, tall, "{kind:?}");
        assert!(small.y > 150.0, "{kind:?}: {small:?}");
    }
}

/// The window is created with the measured size, so everything must be
/// visible in a window of exactly that size.
#[test]
fn window_of_the_measured_size_shows_everything() {
    for kind in [Kind::Touch, Kind::Pin] {
        let size = measure(&view(kind), None);
        assert_eq!(size.x, WIDTH, "{kind:?}");
        let mut harness = sized(view(kind), size.into());
        harness.run();
        let window = window(size.into());
        let meta = "ssh db  |  YubiKey #12345678 PIV 9a";
        for label in ["Закрыть", "Отмена", meta] {
            let rect = harness.get_by_label(label).rect();
            assert!(
                window.contains_rect(rect),
                "{kind:?}: «{label}» at {rect:?}"
            );
        }
        // Not a line of spare room either: the controls follow the text.
        let text = harness.get_by_label(meta).rect();
        let first_control = match kind {
            Kind::Touch | Kind::Confirm => "Отмена",
            Kind::Notice => "OK",
            Kind::Pin => "PIN: от 6 до 8 символов",
        };
        let gap = harness.get_by_label(first_control).rect().top() - text.bottom();
        assert!(
            (0.0..40.0).contains(&gap),
            "{kind:?}: {gap} between text and controls"
        );
    }
}

/// Compact UI highlights the target host prominently and collapses WSL
/// `npiperelay.exe` ancestry into a single short footer line.
#[test]
fn compact_ui_shows_host_and_collapses_wsl_bridge_noise() {
    let body = "Touch the key to allow the signature.\n\
        About 15 s to touch. After \"Cancel\" the key stays busy until that time runs out.\n\
        \n\
        Who:   npiperelay.exe -ei -s //./pipe/yubihelper-agent (pid 16852)\n\
               ← --vm-id {7b3219f8} --handle 1772 (pid 19288)\n\
               ← wslservice.exe (pid 6420)\n\
        Where: i.khramov@team-charlie.ai-01 (10.12.0.109)\n\
               host key SHA256:abc is in known_hosts\n\
        Key:   YubiKey #40763946 PIV 9a (SHA256:def)";
    let view = View {
        title: "YubiKey: touch the key".into(),
        kind: Kind::Touch,
        body: body.into(),
        mark: None,
        lang: Lang::En,
        touch_confirm: false,
    };
    let size = measure(&view, None);
    let mut harness = sized(view, size.into());
    harness.run();
    harness.get_by_label("Touch YubiKey (~15 s)");
    harness.get_by_label("i.khramov@team-charlie.ai-01 (10.12.0.109)");
    harness.get_by_label("WSL  |  YubiKey #40763946 PIV 9a");
    assert!(harness.query_by_label_contains("wslservice.exe").is_none());
    assert!(harness.query_by_label_contains("known_hosts").is_none());
    assert!(harness.query_by_label_contains("SHA256:").is_none());
}

#[test]
fn git_repo_parent_process_and_live_countdown_are_shown() {
    let body = "Touch the key to allow the signature.\n\
        About 14 s to touch. After \"Cancel\" the key stays busy until that time runs out.\n\
        \n\
        Who:   /usr/bin/ssh -o SendEnv=GIT_PROTOCOL git@fox.example.com git-upload-pack 'team/demo/krr.git' (pid 23482)\n\
               ← git --git-dir /home/u/Work/krr/.git ls-remote --symref -- origin HEAD (pid 23481)\n\
               ← /home/u/.t3/wsl-runtime/sha256-abc/t3 __process-launcher (pid 2336)\n\
        Where: git@fox.example.com\n\
               host key SHA256:abc is in known_hosts\n\
        Key:   YubiKey #40763946 PIV 9a (SHA256:def)";
    let view = View {
        title: "YubiKey: touch the key".into(),
        kind: Kind::Touch,
        body: body.into(),
        mark: None,
        lang: Lang::En,
        touch_confirm: false,
    };
    let size = measure(&view, None);
    let mut harness = sized(view, size.into());
    harness.state_mut().remaining_secs = Some(9.2);
    harness.run();
    harness.get_by_label("Touch YubiKey (10 s)");
    harness.get_by_label("git@fox.example.com");
    harness.get_by_label("team/demo/krr.git (fetch)");
    harness.get_by_label("git ls-remote <- t3  |  YubiKey #40763946 PIV 9a");
}

/// The fonts that come with the program must cover what the dialogs say:
/// they are all there is on a machine without the system emoji font.
#[test]
fn bundled_fonts_cover_the_dialog_text_and_every_mark() {
    let fonts = egui::FontDefinitions::default();
    let faces: Vec<ttf_parser::Face<'_>> = fonts
        .font_data
        .values()
        .map(|data| ttf_parser::Face::parse((*data.font).as_ref(), data.index).expect("a font"))
        .collect();
    let needed = format!(
        "{TOUCH_BODY}{PIN_BODY}PIN: от 6 до 8 символов●ОтменаOK…|~Коснись YubiKeyKosketa YubiKeytä"
    )
    .chars()
    .chain(ALPHABET)
    .filter(|c| !c.is_whitespace())
    .collect::<std::collections::BTreeSet<char>>();
    let missing: Vec<char> = needed
        .into_iter()
        .filter(|&c| faces.iter().all(|face| face.glyph_index(c).is_none()))
        .collect();
    assert!(missing.is_empty(), "no glyph for {missing:?}");
}

/// The same for every language the program speaks.
#[test]
fn bundled_fonts_cover_the_texts_of_every_language() {
    let fonts = egui::FontDefinitions::default();
    let faces: Vec<ttf_parser::Face<'_>> = fonts
        .font_data
        .values()
        .map(|data| ttf_parser::Face::parse((*data.font).as_ref(), data.index).expect("a font"))
        .collect();
    for lang in Lang::ALL {
        let missing: Vec<char> = lang
            .texts()
            .all()
            .concat()
            .chars()
            .filter(|c| !c.is_whitespace())
            .filter(|&c| faces.iter().all(|face| face.glyph_index(c).is_none()))
            .collect();
        assert!(missing.is_empty(), "{lang:?}: no glyph for {missing:?}");
    }
}

#[test]
fn buttons_speak_the_language_of_the_dialog() {
    for (lang, cancel, close, hint) in [
        (Lang::En, "Cancel", "Close", "PIN: 6 to 8 characters"),
        (Lang::Ru, "Отмена", "Закрыть", "PIN: от 6 до 8 символов"),
        (Lang::Fi, "Peruuta", "Sulje", "PIN: 6-8 merkkiä"),
    ] {
        let mut harness = sized(
            View {
                lang,
                ..view(Kind::Pin)
            },
            [WIDTH, 420.0],
        );
        harness.run();
        for label in [cancel, close, hint, "OK"] {
            harness.get_by_label(label);
        }
        harness.get_by_label(cancel).click();
        harness.run();
        assert_eq!(
            harness.state().outcome,
            Some(Outcome::Cancelled),
            "{lang:?}"
        );
    }
}

/// Not a check: draws showcase dialogs to PNG files for docs and inspection.
/// Runs only when `YKH_SNAPSHOT_DIR` names a directory.
#[test]
fn draw_for_inspection() {
    let Some(dir) = std::env::var_os("YKH_SNAPSHOT_DIR") else {
        return;
    };
    let fonts = std::env::var_os("YKH_EMOJI_FONT")
        .map(|font| with_emoji_font(std::fs::read(font).expect("the emoji font")));

    let cases: [(&str, View, Option<f32>, &str); 4] = [
        (
            "dialog",
            View {
                title: "YubiKey: touch the key".into(),
                kind: Kind::Touch,
                body: "Touch the key to allow the signature.\n\
                       About 15 s to touch. After \"Cancel\" the key stays busy until that time runs out.\n\
                       \n\
                       Who:   ssh bastion.example.com -W 10.12.0.109:22 (pid 41202)\n\
                       \x20      ← ssh prod-db-01 -A (pid 40977)\n\
                       Where: alice@bastion.example.com (198.51.100.10)\n\
                       \x20      host key SHA256:abc is in known_hosts\n\
                       Next:  prod-db-01 (10.12.0.109)\n\
                       Cert:  alice (7h 45m)\n\
                       Key:   YubiKey #12345678 PIV 9a (SHA256:def)"
                    .into(),
                mark: Some("🐢 🍌 🔑".into()),
                lang: Lang::En,
                touch_confirm: false,
            },
            Some(11.0),
            "",
        ),
        (
            "dialog-git",
            View {
                title: "YubiKey: touch the key".into(),
                kind: Kind::Touch,
                body: "Touch the key to allow the signature.\n\
                       About 15 s to touch. After \"Cancel\" the key stays busy until that time runs out.\n\
                       \n\
                       Who:   /usr/bin/ssh git@git.example.com git-upload-pack 'org/service-api.git' (pid 23482)\n\
                       \x20      ← git ls-remote --symref -- origin HEAD (pid 23481)\n\
                       \x20      ← ide-helper (pid 2336)\n\
                       Where: git@git.example.com\n\
                       \x20      host key SHA256:abc is in known_hosts\n\
                       Key:   YubiKey #12345678 PIV 9a (SHA256:def)"
                    .into(),
                mark: None,
                lang: Lang::En,
                touch_confirm: false,
            },
            Some(12.0),
            "",
        ),
        (
            "dialog-confirm",
            View {
                title: "SSH key: confirm".into(),
                kind: Kind::Confirm,
                body: "Allow this signature?\n\
                       \n\
                       Who:   ssh deploy@staging.example.com (pid 5102)\n\
                       Where: deploy@staging.example.com (203.0.113.42)\n\
                       \x20      host key SHA256:xyz is in known_hosts\n\
                       Key:   id_ed25519_work (SHA256:987)"
                    .into(),
                mark: None,
                lang: Lang::En,
                touch_confirm: true,
            },
            Some(13.0),
            "",
        ),
        (
            "dialog-pin",
            View {
                title: "YubiKey: PIN".into(),
                kind: Kind::Pin,
                body: "Enter the PIN of the key YubiKey #12345678 PIV 9a (YubiKey #12345678).\n\
                       \n\
                       Who:   ssh bastion.example.com -W 10.12.0.109:22 (pid 41202)\n\
                       Where: alice@bastion.example.com (198.51.100.10)\n\
                       \x20      host key SHA256:abc is in known_hosts\n\
                       Next:  prod-db-01 (10.12.0.109)\n\
                       Key:   YubiKey #12345678 PIV 9a (SHA256:def)"
                    .into(),
                mark: None,
                lang: Lang::En,
                touch_confirm: false,
            },
            None,
            "123456",
        ),
    ];

    for (name, view, remaining, typed) in cases {
        let size = measure(&view, fonts.as_ref());
        let mut harness = Harness::builder()
            .with_size(size + egui::Vec2::splat(2.0 * HARNESS_MARGIN))
            .wgpu()
            .build_ui_state(
                move |ui, state| {
                    draw(ui, &view, state);
                },
                State::default(),
            );
        if let Some(fonts) = &fonts {
            harness.ctx.set_fonts(fonts.clone());
        }
        harness.state_mut().remaining_secs = remaining;
        harness.run();
        if !typed.is_empty() {
            type_text(&mut harness, typed);
        }
        let image = harness.render().expect("rendering");
        image
            .save(std::path::Path::new(&dir).join(format!("{name}.png")))
            .expect("saving the picture");
    }
}
