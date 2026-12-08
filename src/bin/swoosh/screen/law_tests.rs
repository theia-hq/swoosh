use super::{Rule, holds, read};

/// The ruled screens, verbatim, each under its name. A change to one of them is a change here.
const SIGNED: &[(&str, &str)] = &[
    (
        "serve's banner",
        "swoosh is serving

  this machine   me/miraclx-mbp
  key            ed01w5exaalx3vluasmzukqiau3bzrvxovdjqj6js46cg337q5ujmlwq

reach
  relays         on
  this network   192.168.1.20:51006

serving
  ping           your devices   round-trip probe
  speed          your devices   throughput test

Press ctrl-c to stop.
",
    ),
    (
        "a bare lock under Touch ID",
        "This machine's key opens with Touch ID, on this Mac only.

locks
  touch-id     on    a touch on this Mac's sensor; opens on this Mac only
  passphrase   off   typed at each use; a copy opens on any machine

To add a passphrase beside Touch ID:
  swoosh lock passphrase
",
    ),
    (
        "join on a second machine",
        "Made this machine's key, with no lock.

To make this machine one of your devices, run this on the machine
that keeps your root, or on your first machine if you have no root yet:

  swoosh invite miraclx-air ed01omxer5i2d4ylpxtnx5h6enlm4t65wcgrs5jo36qav4yp4wnxikra

miraclx-air is this machine's hostname; swoosh rename changes it later.

Then paste the invite it prints.
Invite:
",
    ),
    (
        "the --local refusal",
        "error: could not reach me/laptop
  With --local or SWOOSH_LOCAL, swoosh looks for it on this network,
  or at an address you give.
  On me/laptop, swoosh status lists its addresses under reach.
  Add one of those addresses to your command:
    --peer ed01r25iqp4gca63iwwfjmrgn54ckpnwcvkxl6ylhrtbya32mvgjrpma=<address>
",
    ),
    (
        "serve's banner, serving recv",
        "swoosh is serving

  this machine   me/miraclx-mbp
  key            ed01w5exaalx3vluasmzukqiau3bzrvxovdjqj6js46cg337q5ujmlwq

reach
  relays         on
  this network   192.168.1.20:51006

serving
  ping           your devices   round-trip probe
  speed          your devices   throughput test
  recv           your devices   files, saved to ~/Downloads

Press ctrl-c to stop.
",
    ),
];

#[test]
fn the_signed_screens_hold_the_law() {
    for (source, screen) in SIGNED {
        if let Err(breach) = read(screen) {
            panic!("{source}: {breach}");
        }
    }
}

/// The `--local` refusal as the run prints it, named and unnamed, holds the law: the code's own lines, not
/// a copy of them.
#[test]
fn the_local_refusal_holds_the_law() {
    let bound = swoosh::transport::Bound {
        local: true,
        reach: swoosh::transport::Reach::default(),
    };
    let key = bifrost::NodeId::from_ed25519_secret(&[0x1a; 32]);
    let mut contacts = swoosh::contacts::Contacts::default();
    contacts
        .save(&"me/laptop".parse().expect("a device"), key)
        .expect("the name is free");
    for saved in [contacts, swoosh::contacts::Contacts::default()] {
        let machine = swoosh::peer::Peer::Raw(key)
            .machine(&saved)
            .expect("a key is one machine");
        let refused = swoosh::reach::could_not_reach(&machine, Some(&bound));
        let mut screen = Vec::new();
        crate::print_error(&refused, &mut screen);
        let screen = String::from_utf8(screen).expect("the refusal is UTF-8");
        if let Err(breach) = read(&screen) {
            panic!("{breach}\n{screen}");
        }
    }
}

/// Every refusal of a key file, for each whose, as `main` prints it, holds the law: a lowercase head after
/// `error:`, rows at indent two, details capital with a period, a command alone at indent two. The code's
/// own lines, not a copy. Red when any of them breaks case, period, indent or width.
#[test]
fn every_key_file_refusal_holds_the_law() {
    use swoosh::key_file::KeyFile;

    let home = swoosh::home::Home::resolve(Some("/h".into())).expect("a home");
    for file in [
        KeyFile::machine(&home),
        KeyFile::root(&home),
        KeyFile::copy(std::path::Path::new("/Volumes/STICK")),
    ] {
        for refused in file.every_refusal() {
            let mut screen = Vec::new();
            crate::print_error(&eyre::Report::new(refused), &mut screen);
            let screen = String::from_utf8(screen).expect("the refusal is UTF-8");
            if let Err(breach) = read(&screen) {
                panic!("{breach}\n{screen}");
            }
        }
    }
}

/// The lines said before and around a lock act, which the library prints itself since it asks inside
/// itself: every before-line, every waiting line, every prompt (its trailing space trimmed) and the two
/// refusals of a lock act, held to the law as written, the code's own lines, not a copy of them; the
/// refusals by their bytes too. The law reads a lowercase line as a fact, so each line but a refusal's is
/// held to its capital here. Red when a line breaks case, period or width, or a refusal moves off its words.
#[test]
fn the_lock_lines_hold_the_law() {
    use swoosh::touch::{self, Act};

    let home =
        swoosh::home::Home::resolve(Some(std::env::temp_dir().join("swoosh-law-lines"))).unwrap();
    let file = swoosh::key_file::KeyFile::machine(&home);
    let mut lines: Vec<String> = [
        touch::MAKES_UNDER_PASSPHRASE,
        touch::MAKES_UNDER_TOUCH_ID,
        touch::MAKES_BESIDE_ROOT,
        touch::SEALS_UNDER_PASSPHRASE,
        touch::SEALS_UNDER_TOUCH_ID,
        touch::SEALS_BESIDE_ROOT,
        touch::BESIDE_TOUCH_ID,
        touch::TOUCH_ID_BESIDE,
        touch::CHANGES_TOUCH_ID,
        touch::EVERY_FINGERPRINT,
        touch::TAKES_PASSPHRASE_OFF,
        touch::TAKES_TOUCH_ID_OFF,
        touch::TAKES_LAST_LOCK_OFF,
        touch::ROOT_BESIDE_PASSPHRASE,
        swoosh::passphrase::CHOOSE_HINT,
        swoosh::passphrase::CHOOSE_FIRST,
        swoosh::passphrase::CHOOSE_AGAIN,
    ]
    .map(str::to_owned)
    .into();
    let dir = std::path::Path::new("/tmp/stick");
    for (asked, file) in [
        (swoosh::passphrase::Asked::MachineKey, file.clone()),
        (
            swoosh::passphrase::Asked::Root,
            swoosh::key_file::KeyFile::root(&home),
        ),
        (
            swoosh::passphrase::Asked::Copy(dir),
            swoosh::key_file::KeyFile::copy(dir),
        ),
    ] {
        lines.push(asked.prompt());
        let said = touch::Lines::of(asked, &file, true);
        for act in [
            Act::Use,
            Act::Make,
            Act::Add,
            Act::AddPassphrase,
            Act::Remove,
        ] {
            lines.push(said.waiting(act));
        }
    }
    for line in &lines {
        let line = line.trim_end();
        if let Err(breach) = read(line) {
            panic!("{breach}\n{line}");
        }
        for sentence in line.lines() {
            // A copy's prompt sets its path whole on a line of its own at indent two: the person's text,
            // not a sentence of ours.
            if sentence == format!("  {}", dir.display()) {
                continue;
            }
            assert!(
                sentence.starts_with(char::is_uppercase),
                "a capital: {sentence}"
            );
        }
    }
    // Lowercase still (its law form waits for item 25), so held to width and wrap only. `SHARED_FINGER`
    // wraps its second sentence at the same indent, which the law reads as one sentence.
    for line in [
        swoosh::identity::TOUCH_ID_ALONE_BESIDE_ROOT,
        touch::SHARED_FINGER,
    ] {
        if let Err(breach) = read(line) {
            panic!("{breach}\n{line}");
        }
    }
    for (refused, printed) in [
        (
            swoosh::identity::KEEPS_PASSPHRASE,
            "error: this machine's key keeps its passphrase while your root is here\n  \
             To take Touch ID off instead:\n    \
             swoosh lock touch-id --remove\n",
        ),
        (
            touch::TIMED_OUT,
            "error: Touch ID waited 60 seconds and no touch came\n",
        ),
    ] {
        let mut screen = Vec::new();
        crate::print_error(&eyre::eyre!(refused), &mut screen);
        let screen = String::from_utf8(screen).expect("the refusal is UTF-8");
        assert_eq!(screen, printed);
        if let Err(breach) = read(&screen) {
            panic!("{breach}\n{screen}");
        }
    }
}

/// Every line a touch says on the way to open a key, and every refusal it ends in, as the run prints it:
/// each gate (no enclave, no terminal, ssh, a lock that does not open, one that cannot be checked) and each
/// end of the touch (declined, another key, a failure), for a key with a passphrase to fall to and one with
/// none, mine, the root's and a copy's, the passphrase's retry line included; a lock change by touch that did
/// not land; and the warnings said before a lock is set again. Refusals through `print_error`, warnings as
/// told. Each gate and end must reach a line of its own, so a harness that reached none holds no law. Red
/// when any breaks case, period or width, or a gate or end is not reached.
#[tokio::test]
async fn open_path_refusals_hold_the_law() {
    use swoosh::passphrase::Asked;
    use swoosh::testkit::Counting;
    use swoosh::testkit::touch_id::{
        DEVICE_PASSPHRASE_AND_TOUCH_ID, DEVICE_TOUCH_ID_ALONE, PASSPHRASE,
        ROOT_PASSPHRASE_AND_TOUCH_ID,
    };
    use swoosh::touch::{self, TouchHere, Touched};

    let mut screens = vec![error_screen(&eyre::eyre!(touch::TOUCH_ID_GONE))];
    // What the open calls themselves said, apart from the lines this row pushes itself, so a needle below
    // is found only where an open reached it.
    let mut reached: Vec<String> = Vec::new();
    let scenarios = || {
        let gates = [
            (TouchHere::NoEnclave, keystore::Health::Live, None),
            (TouchHere::NoTerminal, keystore::Health::Live, None),
            (TouchHere::OverSsh("SSH_TTY"), keystore::Health::Live, None),
            (TouchHere::Here, keystore::Health::Dead, None),
            (TouchHere::Here, keystore::Health::Unchecked, None),
        ];
        let ends = [
            Touched::Declined,
            Touched::NotHere,
            Touched::Opened(Some(keystore::Secret::take(&mut [0x77; 32]))),
            Touched::Opened(None),
            Touched::Failed(eyre::eyre!("the enclave refused")),
            Touched::TimedOut,
        ];
        gates
            .into_iter()
            .chain(
                ends.into_iter()
                    .map(|end| (TouchHere::Here, keystore::Health::Live, Some(end))),
            )
            .collect::<Vec<_>>()
    };
    // A copy in a directory whose name alone is unbreakable, so its command, set again at indent four, runs
    // past 80 the way the law allows one holding such a word, wherever the temp dir is.
    let copy_dir = std::env::temp_dir().join(format!(
        "swoosh-law-open-{}-a-copy-of-a-root-kept-on-a-stick-of-its-own",
        std::process::id()
    ));
    // Mine with no root beside it, mine beside a root, mine with a passphrase too, the root's, and a copy's.
    for (at, (fixture, root_kept, asked)) in [
        (&DEVICE_TOUCH_ID_ALONE[..], false, Asked::MachineKey),
        (&DEVICE_TOUCH_ID_ALONE[..], true, Asked::MachineKey),
        (&DEVICE_PASSPHRASE_AND_TOUCH_ID[..], true, Asked::MachineKey),
        (&ROOT_PASSPHRASE_AND_TOUCH_ID[..], true, Asked::Root),
        (
            &ROOT_PASSPHRASE_AND_TOUCH_ID[..],
            true,
            Asked::Copy(&copy_dir),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let mut said_once = None;
        for (case, (here, health, end)) in scenarios().into_iter().enumerate() {
            let dir = std::env::temp_dir().join(format!(
                "swoosh-law-open-{}-{at}-{case}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            swoosh::config::create_store_dir(&dir).expect("a home");
            let home = swoosh::home::Home::resolve(Some(dir.clone())).expect("a home");
            swoosh::identity::make_machine_dir(&home).expect("the key's dir");
            let file = match asked {
                Asked::Root => {
                    private(&home.root_key(), fixture);
                    swoosh::key_file::KeyFile::root(&home)
                }
                Asked::Copy(copy) => {
                    let _ = std::fs::remove_dir_all(copy);
                    std::fs::create_dir_all(copy).expect("the copy's dir");
                    private(&copy.join("root.key"), fixture);
                    swoosh::key_file::KeyFile::copy(copy)
                }
                Asked::MachineKey => {
                    private(&home.key(), fixture);
                    if root_kept {
                        private(&home.root_key(), b"a root kept here");
                    }
                    swoosh::key_file::KeyFile::machine(&home)
                }
            };
            let Some(keystore::Stored::Locked(locked)) = file.load().expect("the fixture reads")
            else {
                panic!("a sealed fixture");
            };
            // For the copy, a wrong passphrase first, so the retry line is said, then the one that opens
            // it: one key's worth, as each try costs a key derivation. `at_this_mac` sets the gate to this
            // Mac's own screen, so the gate is set after it.
            let answers = if matches!(asked, Asked::Copy(_)) {
                &["not the passphrase", PASSPHRASE][..]
            } else {
                &[PASSPHRASE][..]
            };
            let mut prompt = Counting::new(answers.iter().copied())
                .at_this_mac(health)
                .here(here)
                .touching(end);
            let act = if matches!(asked, Asked::MachineKey) {
                touch::USE_MACHINE_KEY
            } else {
                touch::USE_ROOT
            };
            let opened = touch::open(
                &mut prompt,
                &file,
                &locked,
                asked,
                touch::Reason::to_use(act),
            );
            let before = reached.len();
            if let Err(refused) = opened {
                reached.push(error_screen(&refused));
            }
            reached.extend(prompt.said().iter().cloned());
            // Every case says a line or asks the passphrase: no enclave and no terminal fall to it silently.
            assert!(
                reached.len() > before || prompt.events() > 0,
                "key {at}, case {case} reached nothing"
            );
            said_once.get_or_insert_with(|| {
                let lines = touch::Lines::of(asked, &file, touch::holds_passphrase(&locked));
                [lines.dead(), lines.before_set_again()]
            });
            let _ = std::fs::remove_dir_all(&dir);
        }
        // Said by their callers, which add the prefix: once per key.
        for line in said_once.into_iter().flatten() {
            screens.push(format!("{}{line}", touch::WARNING));
        }
    }
    let _ = std::fs::remove_dir_all(&copy_dir);
    // A change by touch that did not land: taking Touch ID off a key under it alone.
    for (case, end) in [
        Touched::Declined,
        Touched::NotHere,
        Touched::Failed(eyre::eyre!("the enclave refused")),
    ]
    .into_iter()
    .enumerate()
    {
        let dir =
            std::env::temp_dir().join(format!("swoosh-law-change-{}-{case}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        swoosh::config::create_store_dir(&dir).expect("a home");
        let home = swoosh::home::Home::resolve(Some(dir.clone())).expect("a home");
        swoosh::identity::make_machine_dir(&home).expect("the key's dir");
        private(&home.key(), &DEVICE_TOUCH_ID_ALONE);
        let mut prompt = Counting::new([])
            .at_this_mac(keystore::Health::Live)
            .touching([end]);
        let refused = swoosh::identity::lock(&home, keystore::Method::TouchId, true, &mut prompt)
            .await
            .expect_err("a touch that did not land refuses");
        reached.push(error_screen(&refused));
        let _ = std::fs::remove_dir_all(&dir);
    }
    for needle in [
        // The gates, refused and said.
        "error: this machine's key opens only with Touch ID, on the Mac that set it\n",
        "error: Touch ID needs a terminal on this Mac to open this machine's key\n",
        "error: this machine's key opens only with Touch ID, which is not asked over ssh\n",
        "warning: Touch ID is not asked over ssh\n",
        "error: Touch ID does not open this machine's key on this Mac now\n",
        "warning: Touch ID does not open your root on this Mac now\n",
        "warning: Touch ID does not open the copy on this Mac now\n",
        "error: Touch ID cannot be checked now, and this machine's key has no other lock\n",
        "warning: Touch ID cannot be checked now\n",
        // The ends of a touch, refused and said.
        "error: Touch ID did not open this machine's key\n  It was cancelled",
        "error: Touch ID did not open this machine's key\n  failure   ",
        "warning: Touch ID did not open your root\n  failure   ",
        "error: the file holding this machine's key was replaced while this ran\n",
        "error: Touch ID waited 60 seconds and no touch came\n",
        "That passphrase does not open it (2 tries left).",
        // A change that did not land.
        "error: Touch ID did not open this machine's key\n  Nothing was changed.\n",
    ] {
        assert!(
            reached.iter().any(|screen| screen.starts_with(needle)),
            "no screen says {needle:?}"
        );
    }
    for screen in screens.iter().chain(&reached) {
        if let Err(breach) = read(screen) {
            panic!("{breach}\n{screen}");
        }
    }
}

/// `report` as `print_error` writes it.
fn error_screen(report: &eyre::Report) -> String {
    let mut screen = Vec::new();
    crate::print_error(report, &mut screen);
    String::from_utf8(screen).expect("the refusal is UTF-8")
}

/// `bytes` written owner-only at `path`, as the key store requires.
fn private(path: &std::path::Path, bytes: &[u8]) {
    use std::os::unix::fs::PermissionsExt as _;

    std::fs::write(path, bytes).expect("write the fixture");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("owner-only");
}

/// A make whose touch did not land, as the run prints it, holds the law at each end and at both places a key
/// is sealed first: the code's own lines through `print_error`, not a copy of them. And the refusal over a
/// file this command did not make.
#[tokio::test]
async fn the_missed_make_refusals_hold_the_law() {
    use swoosh::touch::Touched;

    let ends = || {
        [
            Touched::Declined,
            Touched::NotHere,
            Touched::Failed(eyre::eyre!("the enclave refused")),
            Touched::TimedOut,
        ]
    };
    // A first key is made beside a root only where the root's header reads, so that root is a sealed one.
    let sealed_root = {
        let dir =
            std::env::temp_dir().join(format!("swoosh-law-missed-root-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        swoosh::config::create_store_dir(&dir).expect("a home");
        let root = dir.join("root.key");
        let passphrase = keystore::Passphrase::try_from(zeroize::Zeroizing::new(
            "a passphrase long enough".to_owned(),
        ))
        .expect("a passphrase");
        keystore::KeyFile::strict(root.clone())
            .write(
                &keystore::Secret::generate().expect("a secret"),
                keystore::Protection::Passphrase(&passphrase),
            )
            .expect("seal a root");
        let sealed = std::fs::read(&root).expect("read it back");
        let _ = std::fs::remove_dir_all(&dir);
        sealed
    };
    let mut printed = Vec::new();
    for (at, (touched, plain)) in ends()
        .into_iter()
        .map(|end| (end, None))
        .chain(ends().into_iter().map(|end| (end, Some(false))))
        .chain(ends().into_iter().map(|end| (end, Some(true))))
        .enumerate()
    {
        let dir =
            std::env::temp_dir().join(format!("swoosh-law-missed-{}-{at}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        swoosh::config::create_store_dir(&dir).expect("a home");
        let home = swoosh::home::Home::resolve(Some(dir.clone())).expect("a home");
        let answers: &[&str] = match plain {
            None => &[],
            Some(true) => {
                swoosh::identity::inspect(&home).expect("a plain key");
                std::fs::write(home.root_key(), b"a root kept here").expect("a root");
                &["a passphrase long enough"]
            }
            Some(false) => {
                private(&home.root_key(), &sealed_root);
                &["a passphrase long enough"]
            }
        };
        let mut prompt = swoosh::testkit::Counting::new(answers.iter().copied())
            .at_this_mac(keystore::Health::Live)
            .touching([touched]);
        let refused = swoosh::identity::lock(&home, keystore::Method::TouchId, false, &mut prompt)
            .await
            .expect_err("a miss refuses");
        assert_eq!(prompt.touches().len(), 1, "the touch was asked: {refused}");
        printed.push(refused);
        let _ = std::fs::remove_dir_all(&dir);
    }
    printed.push(eyre::eyre!(swoosh::identity::KEY_ALREADY_THERE));
    for refused in printed {
        let mut screen = Vec::new();
        crate::print_error(&refused, &mut screen);
        let screen = String::from_utf8(screen).expect("the refusal is UTF-8");
        if let Err(breach) = read(&screen) {
            panic!("{breach}\n{screen}");
        }
    }
}

/// A lowercase fact of fixed words, 81 columns: it breaks only the width, since no word is a token alone.
const WIDE: &str =
    "a line of fixed words that runs one column past the screen's width, so it breaks.";

#[test]
fn each_breach_is_caught_by_its_predicate() {
    assert_eq!(WIDE.chars().count(), 81);
    for (breach, rule) in [
        // Two sentences on one line, as a warning once had them.
        (
            "warning: this machine's key was revoked. Your root still works here",
            Rule::TwoSentences,
        ),
        ("error: This …", Rule::HeadCase),
        ("error: could not reach me/laptop.", Rule::HeadPeriod),
        (
            "To add a passphrase:\n  swoosh lock passphrase.",
            Rule::CommandPeriod,
        ),
        // A sentence with no end, as an earlier `root passphrase` line had it.
        (
            "Changed your root's passphrase on this machine",
            Rule::SentenceEnd,
        ),
        // A fact of 81 columns, words that could have wrapped.
        (WIDE, Rule::Width),
        // A retired word, as `status` once printed it; one cut only in its context; a retired command.
        ("signet:   me/laptop", Rule::Retired("signet")),
        ("  lock   plain", Rule::Retired("plain")),
        ("  swoosh invite rm me/tv", Rule::Retired("invite rm")),
    ] {
        let caught = read(breach).err().map(|breach| breach.rule);
        assert_eq!(caught, Some(rule), "{breach}");
    }
    // A whole key in a flag runs to 77, inside 80; a key alone past 80 is one unbreakable word.
    let peer = "    --peer ed01r25iqp4gca63iwwfjmrgn54ckpnwcvkxl6ylhrtbya32mvgjrpma=<address>";
    assert_eq!(peer.len(), 77);
    assert!(read(peer).is_ok());
    assert!(read(&"x".repeat(81)).is_ok());
    // A sentence wrapped at 80 is one sentence, and a prompt's trailing space is not its end.
    assert!(read("To make this machine one\nthat keeps your root:\n").is_ok());
    assert!(read("Invite: ").is_ok());
    assert!(read("error: Touch ID is not available").is_ok());
    // A root's key after `root:`, a relay's host however it is spelled, and a word that only starts like a
    // retired one hold.
    assert!(read("root:ed01w5exaalx3vluasmzukqiau3bzrvxovdjqj6js46cg337q5ujmlwq").is_ok());
    assert!(read("me/nas, relayed through euc1-1.relay.n0.iroh.link").is_ok());
    assert!(read("The original key stays.").is_ok());
    // A path is the person's own text, and `sshd:` is a target the product ships.
    assert!(read("  home           /tmp/swoosh-status-state-mint-1-2").is_ok());
    assert!(read("  ssh        your devices  sshd:").is_ok());
}

/// A copy in an iCloud folder, 54 characters with a space and a `~`, is set again by a command that quotes
/// it, and the quoted span is one unbreakable word, so the line holds at 86 columns. Through the code's own
/// lines. Red when the path prints bare (two words, neither 40), or the law splits a quoted span.
#[test]
fn a_copy_in_a_folder_with_a_space_is_named_quoted_and_holds_the_law() {
    let dir = std::path::Path::new("/Users/me/Library/Mobile Documents/com~apple~CloudDocs");
    assert_eq!(dir.to_string_lossy().chars().count(), 54);
    let lines = swoosh::touch::Lines::of(
        swoosh::passphrase::Asked::Copy(dir),
        &swoosh::key_file::KeyFile::copy(dir),
        true,
    );
    let screen = format!("{}{}", swoosh::touch::WARNING, lines.dead());
    let command = screen.lines().last().expect("a command");
    assert_eq!(
        command,
        "    swoosh root lock touch-id '/Users/me/Library/Mobile Documents/com~apple~CloudDocs'"
    );
    assert_eq!(command.chars().count(), 86);
    if let Err(breach) = read(&screen) {
        panic!("{breach}\n{screen}");
    }
}

/// A command runs past 80 only where its longest word is unbreakable (40 or more, a quoted span one word):
/// a path or a key, which a wrap would break for copy and paste. Short words past 80, a short path pushing
/// the line past 80, and prose holding a long word still breach. Red when the bound moves, a quoted span
/// splits, or prose takes the command's allowance.
#[test]
fn a_command_runs_past_80_only_for_an_unbreakable_word() {
    let copy = |path: &str| format!("    swoosh root lock touch-id {path}");
    let path = |len: usize| format!("/Volumes/{}", "k".repeat(len - "/Volumes/".len()));
    // Spaces throughout, so no piece of it alone is 40: only the span read whole is.
    let quoted = "'/Volumes/My Stick/the copy of my root kept on a stick'".to_owned();
    assert_eq!(quoted.chars().count(), 55);
    let key = format!("ed01{}", "a".repeat(52));
    let short_words = format!("    swoosh {}", "word ".repeat(15))
        .trim_end()
        .to_owned();
    let pushed = format!(
        "    swoosh root lock touch-id {} --and a few more of them",
        path(30)
    );
    let prose = format!(
        "A line of prose that holds one long word {} past 80.",
        "w".repeat(60)
    );
    for (line, cols, holds) in [
        (copy(&path(45)), 75, true),
        (copy(&path(55)), 85, true),
        (copy(&quoted), 85, true),
        // A path with an apostrophe and a space, as a printed command quotes it: three pieces, no one of them
        // 40, joined into one word.
        (
            copy(r"'/Volumes/Bob'\''s Stick/the copy of the root kept on it'"),
            87,
            true,
        ),
        // A quote left open is no span: its short words past 80 breach.
        (
            copy("'/Volumes/My Stick a b c d e f g h i j k l m n o p q r s t u v w x"),
            96,
            false,
        ),
        (short_words.clone(), 85, false),
        (pushed.clone(), 85, false),
        (prose.clone(), prose.chars().count(), false),
        (
            format!("    swoosh connect {key} --to a-machine-of-mine"),
            98,
            true,
        ),
    ] {
        assert_eq!(line.chars().count(), cols, "{line}");
        let caught = read(&line).err().map(|breach| breach.rule);
        assert_eq!(caught, (!holds).then_some(Rule::Width), "{line}");
    }
    assert_eq!(key.chars().count(), 56);
    assert!(prose.chars().count() > 80);
}

/// What a run printed, as a test captures it, is held line by line in its place: a head's case and period
/// and a sentence's end are read on captured bytes the same as on a written screen, and a clean capture of
/// a result, a refusal and a command holds.
#[test]
fn holds_reads_captured_output() {
    let clean = "Sent a.txt to me/laptop.
error: could not reach me/laptop
  To try again:
    swoosh send me/laptop a.txt
";
    assert!(holds(clean).is_ok(), "{clean}");
    for (captured, rule) in [
        (
            "Sent a.txt to me/laptop.\nerror: Could not reach me/laptop\n",
            Rule::HeadCase,
        ),
        (
            "Sent a.txt to me/laptop.\nerror: could not reach me/laptop.\n",
            Rule::HeadPeriod,
        ),
        (
            "error: could not reach me/laptop\n  On me/laptop, run serve\n",
            Rule::SentenceEnd,
        ),
    ] {
        let caught = holds(captured).err().map(|breach| breach.rule);
        assert_eq!(caught, Some(rule), "{captured}");
    }
}

/// A receive row's file, on a line of its own under a row that starts with its clock, reads as a row: a
/// capitalised name with no end holds there, and the same line anywhere else is a sentence with no end.
#[test]
fn a_rows_file_line_reads_as_a_row() {
    let key = "ed01am6ipklnjspwxbowqbkejllo5b6wnfhednyejiwxkikya4no5ndq";
    let rows = format!("00:52  {key} sent 3.1 KiB:\n       Notes.txt\n");
    assert!(holds(&rows).is_ok(), "{rows}");
    for loose in [
        "       Notes.txt\n".to_owned(),
        "Sent a.txt to me/laptop.\n       Notes.txt\n".to_owned(),
    ] {
        let caught = holds(&loose).err().map(|breach| breach.rule);
        assert_eq!(caught, Some(Rule::SentenceEnd), "{loose}");
    }
}
