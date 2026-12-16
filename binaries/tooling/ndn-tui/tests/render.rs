//! Layout invariants of the screens, drawn on ratatui's test backend from
//! a model filled with fixed facts: the elements each screen must show are
//! there, verification codes and invite codes are never cut, actions are
//! offered only where the device's role allows them, and fingerprints show
//! only in details. No wording is pinned (words come from `words`).

use ndn_cert::report::{IdentityStatus, MembershipInfo, MembershipRelation, RootStoreStatus};
use ndn_cert::{
    CaInviteListing, CaIssuedListing, CreatedInvite, DeviceState, InviteEntry, InviteInfo,
    InvitePairing, InviteState, IssuedEntry, RevokedBy,
};
use ndn_mgmt_wire::{
    ApprovalListing, LinkEntry, LinkFaultReport, LinkListing, LinkPathEntry, LinkRelayEntry,
    PendingApproval,
};
use ndn_tui::app::{App, Command, Effect, Key, Modal, Msg, Screen, Section};
use ndn_tui::model::{Anchor, EndingFact, RootFacts, Update};
use ndn_tui::root::RootOp;
use ndn_tui::{ui, words};

const CODE: &str = "482 913";
const ROOT_FP: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

fn membership(ns: &str, relation: MembershipRelation, role: &str) -> MembershipInfo {
    let identity = if role.is_empty() {
        String::new()
    } else {
        format!("{ns}/{role}/desk")
    };
    MembershipInfo {
        namespace: ns.into(),
        version: 7,
        relation,
        role: role.into(),
        key: if identity.is_empty() {
            String::new()
        } else {
            format!("{identity}/KEY/%01")
        },
        identity,
        valid_until: "2027-01-16T00:00:00Z".into(),
        node_identity: false,
        root_fingerprint: ROOT_FP.into(),
    }
}

fn pending() -> PendingApproval {
    PendingApproval {
        request_id: "req-1".into(),
        key_name: "/home/bob/member/laptop/KEY/%02".into(),
        namespace: "/home/bob".into(),
        role: "member".into(),
        device: "laptop".into(),
        code: CODE.into(),
        state: "pending".into(),
        created_secs: 1_700_000_000,
        expires_secs: 4_000_000_000,
        approver: String::new(),
        reason: String::new(),
        invite_id: String::new(),
        suggested_device: String::new(),
        endpoints: Vec::new(),
    }
}

fn invite_entry(id: &str, state: InviteState) -> InviteEntry {
    InviteEntry {
        id: id.into(),
        info: InviteInfo {
            role: Some("member".into()),
            scope: Some("/home/bob/member".into()),
            created_secs: 1_700_000_000,
            expires_secs: Some(4_000_000_000),
            device: Some("phone".into()),
            created_by: "uid 1000 (bob)".into(),
            state,
            ended_secs: None,
            redeemed_for: None,
            pairing: None,
            approval_only: false,
        },
    }
}

fn issued(device: &str, revoked: bool) -> IssuedEntry {
    issued_in(
        device,
        if revoked {
            DeviceState::Revoked {
                by: RevokedBy::Version {
                    version: 2,
                    lost_at: None,
                },
            }
        } else {
            DeviceState::Valid {
                until: 1_798_761_600_000,
            }
        },
    )
}

fn issued_in(device: &str, state: DeviceState) -> IssuedEntry {
    IssuedEntry {
        certificate: format!("/home/bob/member/{device}/KEY/%01/NDNCERT/v=1"),
        key: format!("/home/bob/member/{device}/KEY/%01"),
        identity: format!("/home/bob/member/{device}"),
        role: Some("member".into()),
        device: Some(device.into()),
        valid_from: "20261001T000000Z".into(),
        valid_until: "20270101T000000Z".into(),
        state,
    }
}

/// The root key of /home/bob as its main device holds it: a plain file, no
/// recovery kit, one expired guest key to end; `notice` is what the held
/// context's roles earn.
fn root_facts(notice: Option<&str>) -> RootFacts {
    RootFacts {
        namespace: "/home/bob".into(),
        key: "/home/bob/KEY/root".into(),
        store: "file".into(),
        location: "/var/lib/ndn/pib/root".into(),
        version: Some(7),
        anchors: vec![Anchor {
            key: "/home/bob/KEY/root".into(),
            recovery_kit: false,
            fingerprint: ROOT_FP.into(),
        }],
        ending: vec![EndingFact {
            key: "/home/bob/guest/ann/KEY/%02".into(),
            why: "expired 2026-11-01T00:00:00.000Z".into(),
            cut_line: "cut /home/bob/guest/ann/KEY/%02 <file> --held-before \
                       2026-11-01T00:00:00.000Z"
                .into(),
        }],
        notice: notice.map(str::to_owned),
        enc: "encryption key 5f3a, escrow on".into(),
    }
}

/// A main device of /home/bob (no recovery kit, a plain-file root key),
/// a member of /work, following /news; one request waiting.
fn app() -> App {
    let mut app = App::new("/run/ndn/mgmt.sock");
    let updates = vec![
        Update::Identity(Ok(IdentityStatus {
            identity: Some("/home/bob/admin/desk".into()),
            is_ephemeral: false,
            pib_path: "/var/lib/ndn/pib".into(),
            key: Some("/home/bob/admin/desk/KEY/%01".into()),
            valid_until: Some("20270101T000000Z".into()),
            days_left: Some(74.5),
            node_identity_source: None,
            signing_identities: Vec::new(),
            root_stores: vec![RootStoreStatus {
                namespace: "/home/bob".into(),
                kind: "file".into(),
                key: "/home/bob/KEY/root".into(),
            }],
            unavailable_keys: Vec::new(),
            keys: Vec::new(),
            secrets: Vec::new(),
            keys_in_files: false,
        })),
        Update::Memberships(Ok(vec![
            membership("/home/bob", MembershipRelation::Owner, "admin"),
            membership("/work", MembershipRelation::Member, "member"),
            membership("/news", MembershipRelation::Following, ""),
        ])),
        Update::Roots(Ok(vec![root_facts(None)])),
        Update::Approvals(Ok(ApprovalListing {
            rows: vec![pending()],
            notes: Vec::new(),
        })),
        Update::Invites(Ok(vec![CaInviteListing {
            ca: "/home/bob".into(),
            namespace: "/home/bob".into(),
            invites: vec![
                invite_entry("inv-open", InviteState::Outstanding),
                invite_entry("inv-used", InviteState::Redeemed),
            ],
        }])),
        Update::Issued(Ok(vec![CaIssuedListing {
            ca: "/home/bob".into(),
            namespace: "/home/bob".into(),
            certificates: vec![issued("phone", false), issued("tv", true)],
        }])),
        Update::Links(Ok(LinkListing {
            links: vec![
                LinkEntry {
                    label: "phone".into(),
                    device: "/home/bob/member/phone".parse().ok(),
                    paths: vec![LinkPathEntry {
                        kind: "direct".into(),
                        face_id: 300,
                        remote: Some("192.168.1.23:6367".into()),
                        rtt_micros: Some(4_000),
                        age_secs: 60,
                        via: None,
                    }],
                    direct_state: "up".into(),
                    mode: Some("on-demand".into()),
                    ..Default::default()
                },
                LinkEntry {
                    label: "home-vps".into(),
                    paths: vec![LinkPathEntry {
                        kind: "link".into(),
                        face_id: 301,
                        ..Default::default()
                    }],
                    direct_state: "none".into(),
                    mode: Some("always".into()),
                    relay: Some(LinkRelayEntry {
                        source: "namespace:/home/bob".into(),
                        preference: 0,
                        state: "linked".into(),
                        detail: None,
                    }),
                    ..Default::default()
                },
            ],
            ..Default::default()
        })),
    ];
    for u in updates {
        app.handle(Msg::Update(u));
    }
    app
}

fn render(app: &App, w: u16, h: u16) -> String {
    ui::render_text(app, w, h)
}

#[test]
fn home_lists_every_prefix_with_relation_trust_and_the_waiting_request() {
    let app = app();
    let screen = render(&app, 100, 24);
    for ns in ["/home/bob", "/work", "/news"] {
        assert!(screen.contains(ns), "{ns} missing:\n{screen}");
    }
    for label in [
        words::relation(MembershipRelation::Owner, "admin"),
        words::relation(MembershipRelation::Member, "member"),
        words::relation(MembershipRelation::Following, ""),
    ] {
        assert!(
            screen.contains(label),
            "relation {label:?} missing:\n{screen}"
        );
    }
    assert!(
        screen.contains("version 7"),
        "trust version missing:\n{screen}"
    );
    assert!(
        screen.contains(CODE),
        "the request's code is cut:\n{screen}"
    );
    // The safety warnings: no recovery kit, plain-file main key, a key whose
    // authority over data ended waiting to be ended.
    assert_eq!(screen.matches('⚠').count(), 3, "warnings:\n{screen}");
}

/// Round-8 L-b: a root whose held context lists fewer than every device role
/// in DataRequiresCut (a namespace made before `init` listed all four) shows
/// the notice that names the command listing them all, with the other
/// warnings of the home screen; one that lists every role shows none.
#[test]
fn a_root_listing_fewer_roles_shows_the_notice_naming_the_command() {
    let notice = "/home/bob: Data of lapsed keys is refused only for roles guest; to refuse it \
                  for every role, run on the root device: ndn-fwd schema data-requires-cut \
                  admin,member,node,guest --namespace /home/bob";
    let mut app = app();
    app.handle(Msg::Update(Update::Roots(Ok(vec![root_facts(Some(
        notice,
    ))]))));
    let screen = render(&app, 160, 30);
    for want in [
        "Data of lapsed keys is refused only for roles guest",
        "schema data-requires-cut",
    ] {
        assert!(
            screen.contains(want),
            "the notice ({want:?}) is missing:\n{screen}"
        );
    }
    assert_eq!(screen.matches('⚠').count(), 4, "warnings:\n{screen}");

    app.handle(Msg::Update(Update::Roots(Ok(vec![root_facts(None)]))));
    let screen = render(&app, 160, 30);
    assert!(
        !screen.contains("data-requires-cut"),
        "a context listing every role is told nothing:\n{screen}"
    );
}

#[test]
fn verification_codes_are_never_cut() {
    let mut app = app();
    for (w, h) in [(60, 20), (80, 24), (120, 40)] {
        app.modal = Some(Modal::Approve(pending()));
        let screen = render(&app, w, h);
        assert!(
            screen.contains(&ui::spread(CODE)),
            "the code is cut at {w}x{h}:\n{screen}"
        );
        app.modal = None;
        app.screen = Screen::Prefix("/home/bob".into());
        app.section = Section::Requests;
        let screen = render(&app, w, h);
        assert!(
            screen.contains(CODE),
            "the code is cut in the list at {w}x{h}:\n{screen}"
        );
        app.screen = Screen::Prefixes;
    }
}

/// The approval dialog says which invite the request used, and the device
/// name the invite was made for when the device chose another.
#[test]
fn the_approval_shows_the_invite_it_used() {
    let mut app = app();
    app.modal = Some(Modal::Approve(PendingApproval {
        invite_id: "0a1b2c3d".into(),
        suggested_device: "pixel".into(),
        ..pending()
    }));
    let screen = render(&app, 120, 40);
    assert!(
        screen.contains("0a1b2c3d") && screen.contains("pixel"),
        "{screen}"
    );
    app.modal = Some(Modal::Approve(pending()));
    let screen = render(&app, 120, 40);
    assert!(screen.contains("It used no invite."), "{screen}");
}

/// R42: the approval dialog of a node's request shows the endpoints it says it takes links at.
#[test]
fn the_approval_shows_where_a_node_takes_links() {
    let mut app = app();
    app.modal = Some(Modal::Approve(PendingApproval {
        role: "node".into(),
        endpoints: vec!["192.168.1.20:6363".into(), "[2001:db8::1]:6363".into()],
        ..pending()
    }));
    let screen = render(&app, 120, 40);
    assert!(
        screen.contains("It says it takes links at 192.168.1.20:6363, [2001:db8::1]:6363."),
        "{screen}"
    );
    app.modal = Some(Modal::Approve(pending()));
    assert!(!render(&app, 120, 40).contains("takes links at"));
}

#[test]
fn a_prefix_shows_what_the_role_allows_and_no_more() {
    let mut app = app();
    app.screen = Screen::Prefix("/home/bob".into());
    let owner = render(&app, 120, 40);
    for title in [
        "Waiting for approval",
        "Members",
        "Invites",
        "Recovery kits",
        "Keys to end",
    ] {
        assert!(
            owner.contains(title),
            "owner screen lacks {title}:\n{owner}"
        );
    }
    assert!(
        owner.contains("phone") && owner.contains("tv"),
        "members:\n{owner}"
    );
    assert!(
        owner.contains("i invite") && owner.contains("k new kit"),
        "owner keys:\n{owner}"
    );

    app.screen = Screen::Prefix("/news".into());
    let follower = render(&app, 120, 40);
    for title in [
        "Waiting for approval",
        "Invites",
        "Recovery kits",
        "Keys to end",
    ] {
        assert!(
            !follower.contains(title),
            "a follower is offered {title}:\n{follower}"
        );
    }
    for key in [
        "i invite",
        "k new kit",
        "x remove device",
        "m move main key",
    ] {
        assert!(
            !follower.contains(key),
            "a follower is offered {key}:\n{follower}"
        );
    }
}

/// The root view says which person encryption key the held version lists
/// and whether escrow is on, in ndn-namespace's words.
#[test]
fn the_root_view_shows_the_encryption_key_and_escrow() {
    let mut app = app();
    app.screen = Screen::Prefix("/home/bob".into());
    let screen = render(&app, 120, 40);
    assert!(
        screen.contains("encryption key 5f3a, escrow on"),
        "no encryption key line:\n{screen}"
    );
}

/// The kit form's escrow toggle: off by default with every kind offered;
/// on, it shows both warnings verbatim and hides the security key, which
/// takes no escrow; the kit is made with escrow.
#[test]
fn the_kit_form_toggles_escrow_and_hides_the_security_key() {
    use ndn_namespace::root::enc::{FILE_KIT_ESCROW_WARNING, WORD_KIT_ESCROW_WARNING};
    let mut app = app();
    app.screen = Screen::Prefix("/home/bob".into());
    assert!(app.handle(Msg::Key(Key::Char('k'))).is_empty());
    let off = render(&app, 120, 40);
    assert!(off.contains("YubiKey"), "{off}");
    assert!(off.contains("escrow off"), "{off}");
    assert!(!off.contains(WORD_KIT_ESCROW_WARNING), "{off}");

    assert!(app.handle(Msg::Key(Key::Char('e'))).is_empty());
    let on = render(&app, 120, 40);
    assert!(on.contains("e  escrow on"), "{on}");
    assert!(!on.contains("YubiKey"), "{on}");
    assert!(on.contains(WORD_KIT_ESCROW_WARNING), "{on}");
    assert!(on.contains(FILE_KIT_ESCROW_WARNING), "{on}");
    // The security key is not a choice with escrow on.
    assert!(app.handle(Msg::Key(Key::Char('h'))).is_empty());
    assert!(
        matches!(app.modal, Some(Modal::Kit { .. })),
        "{:?}",
        app.modal
    );

    match app.handle(Msg::Key(Key::Char('w'))).as_slice() {
        [Effect::Run(Command::Root(RootOp::KitCreate { escrow, .. }))] => assert!(*escrow),
        other => panic!("no word kit made: {other:?}"),
    }

    // Checking a kit has no escrow toggle.
    app.modal = None;
    assert!(app.handle(Msg::Key(Key::Char('c'))).is_empty());
    assert!(app.handle(Msg::Key(Key::Char('e'))).is_empty());
    let check = render(&app, 120, 40);
    assert!(!check.contains("e  escrow"), "{check}");
    assert!(check.contains("YubiKey"), "{check}");
}

/// Type `text` into the open dialog.
fn type_text(app: &mut App, text: &str) {
    for c in text.chars() {
        assert!(app.handle(Msg::Key(Key::Char(c))).is_empty());
    }
}

#[test]
fn removing_a_device_asks_when_it_was_lost_and_drops_the_cut_only_when_chosen() {
    let mut app = app();
    app.screen = Screen::Prefix("/home/bob".into());
    app.section = Section::Members;
    app.selected = 0;
    assert!(app.handle(Msg::Key(Key::Char('x'))).is_empty());
    let screen = render(&app, 120, 40);
    assert!(
        screen.contains("When did you lose it?") && screen.contains("Cut file"),
        "the remove dialog offers no cut:\n{screen}"
    );

    // Enter without a cut file revokes nothing: removing without a cut is
    // its own choice, which says what it costs.
    assert!(app.handle(Msg::Key(Key::Enter)).is_empty());
    assert!(
        matches!(app.modal, Some(Modal::RemoveWithoutCut { .. })),
        "{:?}",
        app.modal
    );
    assert!(app.handle(Msg::Key(Key::Char('n'))).is_empty());
    assert!(matches!(app.modal, Some(Modal::Remove(_))));

    // A cut file without a loss time, or with one in the future, is not
    // taken: the cut is checked against when the device was lost.
    assert!(app.handle(Msg::Key(Key::Tab)).is_empty());
    type_text(&mut app, "/tmp/phone.cut");
    assert!(app.handle(Msg::Key(Key::Enter)).is_empty());
    assert!(matches!(app.modal, Some(Modal::Remove(_))));
    type_text(&mut app, "2999-01-01T00:00:00Z");
    assert!(app.handle(Msg::Key(Key::Enter)).is_empty());
    assert!(matches!(app.modal, Some(Modal::Remove(_))));

    // A loss time and the cut file: revoked with that cut.
    let Some(Modal::Remove(form)) = &mut app.modal else {
        unreachable!()
    };
    form.lost.text.clear();
    type_text(&mut app, "2h ago");
    match app.handle(Msg::Key(Key::Enter)).as_slice() {
        [Effect::Run(Command::Root(RootOp::Revoke { cut: Some(cut), .. }))] => {
            assert_eq!(cut.file, std::path::PathBuf::from("/tmp/phone.cut"));
            assert_eq!(cut.lost, "2h ago");
        }
        other => panic!("not revoked with the cut: {other:?}"),
    }
}

#[test]
fn an_invite_shows_its_code_link_and_qr_when_it_fits() {
    let mut app = app();
    let link = "ndn-trust://invite/AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0-P0BBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWltcXV5fYGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9fn8";
    let invite = CreatedInvite {
        id: "inv-new".into(),
        ca: "/home/bob".into(),
        namespace: "/home/bob".into(),
        info: invite_entry("inv-new", InviteState::Outstanding).info,
        token: "Zx9q-T4kLm2P8vRw5yAa1Q".into(),
        link: link.into(),
    };
    app.modal = Some(Modal::InviteMade(invite));
    let big = render(&app, 120, 60);
    assert!(
        big.contains("Zx9q-T4kLm2P8vRw5yAa1Q"),
        "the code is cut:\n{big}"
    );
    assert!(big.contains('█'), "no QR code on a large screen:\n{big}");
    let small = render(&app, 80, 24);
    assert!(
        small.contains("Zx9q-T4kLm2P8vRw5yAa1Q"),
        "the code is cut:\n{small}"
    );
}

#[test]
fn connections_show_peer_carried_prefix_path_and_relays() {
    let mut app = app();
    app.screen = Screen::Connections;
    let screen = render(&app, 120, 30);
    assert!(
        screen.contains("phone") && screen.contains("home-vps"),
        "{screen}"
    );
    assert!(
        screen.contains("/home/bob"),
        "the carried prefix is missing:\n{screen}"
    );
    assert!(screen.contains("4 ms"), "rtt missing:\n{screen}");
    assert!(screen.contains("Relays"), "relays missing:\n{screen}");
}

/// A daemon built with the test-only fault layer says so on the connections
/// screen; one without says nothing.
#[test]
fn connections_say_when_the_daemon_has_the_fault_layer() {
    let mut app = app();
    app.screen = Screen::Connections;
    let plain = render(&app, 120, 30);
    assert!(
        !plain.contains("fault layer"),
        "a notice without the layer:\n{plain}"
    );
    app.handle(Msg::Update(Update::Links(Ok(LinkListing {
        fault_injection: Some(Box::new(LinkFaultReport {
            profile: Some("drop=0.2".into()),
            ..Default::default()
        })),
        ..Default::default()
    }))));
    let screen = render(&app, 120, 30);
    assert!(screen.contains("fault layer"), "{screen}");
    assert!(screen.contains("drop=0.2"), "{screen}");
}

#[test]
fn fingerprints_and_the_event_log_show_only_in_details() {
    let mut app = app();
    app.screen = Screen::Prefix("/home/bob".into());
    let plain = render(&app, 160, 50);
    assert!(
        !plain.contains(&ROOT_FP[..16]),
        "a fingerprint outside details:\n{plain}"
    );
    app.handle(Msg::Key(Key::Char('d')));
    let details = render(&app, 160, 50);
    assert!(
        details.contains(&ROOT_FP[..16]),
        "no fingerprint in details:\n{details}"
    );
    assert!(
        details.contains("Events"),
        "no event log in details:\n{details}"
    );
}

/// The open new-prefix form.
fn new_prefix_form(app: &mut App) -> &mut ndn_tui::app::NewPrefixForm {
    match &mut app.modal {
        Some(Modal::NewPrefix(form)) => form,
        other => panic!("no new-prefix form: {other:?}"),
    }
}

#[test]
fn a_new_prefix_named_after_its_own_key_is_started_without_a_typed_name() {
    let mut app = app();
    assert!(app.handle(Msg::Key(Key::Char('n'))).is_empty());
    new_prefix_form(&mut app).device.text = "desk".into();
    // A typed prefix carrying a key's hash is refused in the form: no new
    // key hashes to a name typed before it.
    type_text(&mut app, &format!("/user/161={}", "%AB".repeat(32)));
    assert!(app.handle(Msg::Key(Key::Enter)).is_empty());
    assert!(new_prefix_form(&mut app).problem.is_some());

    // Named after its own key: the typed prefix is not asked (Tab skips it).
    assert!(app.handle(Msg::Key(Key::BackTab)).is_empty());
    assert!(app.handle(Msg::Key(Key::Char('>'))).is_empty());
    assert!(app.handle(Msg::Key(Key::Tab)).is_empty());
    assert_eq!(new_prefix_form(&mut app).field, 2);
    let screen = render(&app, 120, 30);
    assert!(screen.contains("/user/<hash"), "{screen}");

    // Its key cannot be kept on a security key: refused in the form.
    assert!(app.handle(Msg::Key(Key::Tab)).is_empty());
    let form = new_prefix_form(&mut app);
    form.store = ndn_tui::app::NEW_ROOT_STORES
        .iter()
        .position(|s| *s == ndn_cert::RootStoreKind::YubikeyPiv)
        .unwrap();
    form.problem = None;
    assert!(app.handle(Msg::Key(Key::Enter)).is_empty());
    assert!(new_prefix_form(&mut app).problem.is_some());

    assert!(app.handle(Msg::Key(Key::Char('<'))).is_empty());
    match app.handle(Msg::Key(Key::Enter)).as_slice() {
        [Effect::Run(Command::Root(RootOp::Init { namespace, .. }))] => {
            assert_eq!(namespace, &None)
        }
        other => panic!("not started named after its key: {other:?}"),
    }
}

#[tokio::test]
async fn a_prefix_named_after_its_own_key_is_shared_by_its_name_alone() {
    let pib = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("ndn-tui-self-certifying-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&pib);
    // Keys in files: the test never reaches the user's keychain.
    ndn_security::FilePib::create(&pib, None, ndn_security::KeyStore::File).unwrap();
    // No secret is asked for a plain-file main key.
    let (asks, _) = tokio::sync::mpsc::channel(1);
    let done = ndn_tui::root::run(
        RootOp::Init {
            namespace: None,
            device: "desk".into(),
            store: ndn_cert::RootStoreKind::File,
        },
        &pib,
        "/nonexistent/mgmt.sock",
        None,
        &ndn_tui::root::TuiSecrets::new(asks),
    )
    .await;
    let _ = std::fs::remove_dir_all(&pib);
    let done = done.unwrap_or_else(|f| panic!("not started: {}", f.words()));
    let ndn_tui::root::RootDone::Initialized {
        namespace,
        name_link: Some(name_link),
        ..
    } = &done
    else {
        panic!("no name-only link: {done:?}");
    };
    assert!(namespace.starts_with("/user/161="), "{namespace}");
    match ndn_trust_envelope::TrustEnvelope::from_uri(name_link) {
        Ok(ndn_trust_envelope::TrustEnvelope::Anchor {
            namespace: Some(named),
            fingerprint: None,
            context_data: None,
            ..
        }) => assert_eq!(&named, namespace),
        other => panic!("not a name-only anchor link: {other:?}"),
    }

    // The started dialog offers that link to scan.
    let name_link = name_link.clone();
    let mut app = app();
    app.handle(Msg::Done(Box::new(ndn_tui::app::Outcome::Root(Ok(done)))));
    match &app.modal {
        Some(Modal::Started(started)) => assert_eq!(started.link.as_ref(), Some(&name_link)),
        other => panic!("not started: {other:?}"),
    }
}

/// A recovery from a file kit that nothing answered: the kit's own copy is
/// offered in its own dialog — its date as written in the file and its
/// version, the devices to pair again and the newer changes replaced — and
/// a yes recovers at exactly that version (`kit_copy`); the held-version
/// dialog is not the one shown.
#[test]
fn nothing_answering_offers_the_kits_copy_at_its_version_and_date() {
    let mut app = app();
    app.handle(Msg::Key(Key::Char('r')));
    let Some(Modal::Recover(form)) = &mut app.modal else {
        panic!("no recover form: {:?}", app.modal)
    };
    form.kit = 1;
    form.file.text = "/tmp/bob.ndnkit".into();
    match app.handle(Msg::Key(Key::Enter)).as_slice() {
        [Effect::Run(Command::Root(RootOp::Recover { .. }))] => {}
        other => panic!("not recovering: {other:?}"),
    }
    let written = 1_765_800_000;
    let refusal = ndn_cert::report::TrustRefusal::new(
        ndn_cert::report::code::NEWEST_UNCONFIRMED,
        "nothing of the namespace answered",
    )
    .with("namespace", "/home/bob")
    .with("v_kit", 4)
    .with("written_secs", written);
    app.handle(Msg::Done(Box::new(ndn_tui::app::Outcome::Root(Err(
        ndn_tui::daemon::Failure::Refused(refusal),
    )))));
    let screen = render(&app, 200, 40);
    assert!(screen.contains("Nothing answered."), "{screen}");
    assert!(
        screen.contains(&ndn_cert::kit_written_date(written)),
        "{screen}"
    );
    assert!(screen.contains("(version 4)"), "{screen}");
    assert!(!screen.contains("version held here"), "{screen}");
    match app.handle(Msg::Key(Key::Char('y'))).as_slice() {
        [Effect::Run(Command::Root(op))] => {
            assert!(format!("{op:?}").contains("kit_copy: Some(4)"), "{op:?}")
        }
        other => panic!("not recovering from the kit's copy: {other:?}"),
    }
}

/// The line of `screen` naming `who`, and its index.
fn line_of<'a>(screen: &'a str, who: &str) -> (usize, &'a str) {
    screen
        .lines()
        .enumerate()
        .find(|(_, l)| l.contains(who))
        .unwrap_or_else(|| panic!("no line for {who}:\n{screen}"))
}

/// Members shows each device in the state ndn-cert decided, in the
/// listing's order (the TUI sorts nothing), in the panel's words.
#[test]
fn members_show_each_state_in_the_listing_order() {
    let at = 1_798_934_400_000; // 3 Jan 2027
    let listed = vec![
        issued_in("zed", DeviceState::Valid { until: at }),
        issued_in(
            "yan",
            DeviceState::Renewing {
                until: at,
                last_failure: Some("nothing-to-renew".into()),
            },
        ),
        issued_in(
            "xia",
            DeviceState::KeyToEnd {
                lapsed_at: at,
                held_before: at,
            },
        ),
        issued_in("ted", DeviceState::CaRevoked { held_before: at }),
        issued_in(
            "wes",
            DeviceState::Replaced {
                by: "/home/bob/member/wes/KEY/%02".parse().unwrap(),
                enrolled: at,
                held_before: at,
            },
        ),
        issued_in("vic", DeviceState::Lapsed { at }),
        issued_in(
            "una",
            DeviceState::Revoked {
                by: RevokedBy::Version {
                    version: 8,
                    lost_at: Some(1_796_220_000_000),
                },
            },
        ),
    ];
    let mut app = app();
    app.handle(Msg::Update(Update::Issued(Ok(vec![CaIssuedListing {
        ca: "/home/bob".into(),
        namespace: "/home/bob".into(),
        certificates: listed.clone(),
    }]))));
    app.screen = Screen::Prefix("/home/bob".into());
    app.section = Section::Members;
    let screen = render(&app, 220, 60);
    let mut last = 0;
    for m in &listed {
        let name = m.device.as_deref().unwrap();
        let (i, line) = line_of(&screen, &format!("{name:<16}"));
        assert!(i > last, "{name} is out of the listing order:\n{screen}");
        last = i;
        let words = words::device_state(&m.state);
        assert!(line.contains(&words), "{name} lacks \"{words}\":\n{line}");
    }
    assert_eq!(
        words::device_state(&listed[2].state),
        "key to end since 3 Jan 2027, by this device's clock"
    );
    assert!(words::device_state(&listed[1].state).contains("renewal due"));
    // The CA's record alone never reads as removed: its Data is accepted.
    let ca_only = words::device_state(&listed[3].state);
    assert!(!ca_only.contains("removed") && ca_only.contains("until the key is ended"));
    // R29: the loss time the root signed into the key's cut.
    assert_eq!(
        words::device_state(&listed[6].state),
        "removed in version 8, lost 2 Dec 2026, 14:00 UTC"
    );
}

/// Invites marks pairing codes from `pairing`, and never shows the
/// pairing hint.
#[test]
fn invites_mark_pairing_codes_and_never_show_the_hint() {
    let hint = "c0ffee00c0ffee00c0ffee00c0ffee00";
    let mut pairing = invite_entry("inv-pair", InviteState::Outstanding);
    pairing.info.pairing = Some(InvitePairing {
        hint: hint.into(),
        mode: "token".into(),
        link: None,
    });
    pairing.info.device = Some("tablet".into());
    let mut app = app();
    app.handle(Msg::Update(Update::Invites(Ok(vec![CaInviteListing {
        ca: "/home/bob".into(),
        namespace: "/home/bob".into(),
        invites: vec![
            pairing,
            invite_entry("inv-open", InviteState::Outstanding),
            invite_entry("inv-x", InviteState::Withdrawn),
        ],
    }]))));
    app.screen = Screen::Prefix("/home/bob".into());
    app.section = Section::Invites;
    for details in [false, true] {
        app.details = details;
        let screen = render(&app, 220, 60);
        assert!(!screen.contains(hint), "the hint is shown:\n{screen}");
        let (_, line) = line_of(&screen, "for tablet");
        assert!(line.contains(words::PAIRING_CODE), "{line}");
        let marked = screen
            .lines()
            .filter(|l| l.contains(words::PAIRING_CODE))
            .count();
        assert_eq!(marked, 1, "only the pairing code is marked:\n{screen}");
    }
}
