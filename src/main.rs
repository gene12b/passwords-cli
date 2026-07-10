use std::{process::exit, thread::sleep, time::Duration};

use arboard::Clipboard;
use clap::Parser;
use daemonize::Daemonize;
use kbd::{
    hotkey::{Hotkey, Modifier},
    key::Key,
};
use kbd_global::manager::HotkeyManager;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();

    let password_gen = passwords::PasswordGenerator::new()
        .length(args.num_chars)
        .spaces(!args.no_spaces)
        .numbers(!args.no_numbers)
        .lowercase_letters(!args.no_lowercase)
        .uppercase_letters(!args.no_uppercase)
        .exclude_similar_characters(args.exclude_similar_characters)
        .symbols(!args.no_symbols);
    let pword = password_gen.generate_one()?;

    if args.echo_flag {
        println!("pword: {pword}");
    }
    let daemon = Daemonize::new()
        .stdout(daemonize::Stdio::keep())
        .stderr(daemonize::Stdio::keep())
        .privileged_action(move || {
            let manager = HotkeyManager::new().unwrap();
            let _paste_gaurd = manager
                .register(
                    Hotkey::new(Key::V).modifier(Modifier::Ctrl),
                    allow_paste_before_termination,
                )
                .unwrap();
            let _shift_paste_gaurd = manager
                .register(
                    Hotkey::new(Key::V)
                        .modifier(Modifier::Ctrl)
                        .modifier(Modifier::Shift),
                    allow_paste_before_termination,
                )
                .unwrap();
            let mut clipboard = Clipboard::new().unwrap();
            clipboard.set_text(&pword).unwrap();
            println!("Password copied to clipboard.");
            if args.summary_score {
                let (score, message) = get_score_and_message(&pword);
                println!("Score: {score}/100, password {message}");
            }
            std::thread::park();
        });
    match daemon.start() {
        Ok(()) => {}
        Err(err) => eprintln!("{err}"),
    }

    Ok(())
}

#[derive(Debug, Parser)]
#[clap(version, about)]
struct Args {
    #[arg(value_parser = str::parse::<usize>, default_value_t = 20)]
    num_chars: usize,
    #[arg(short, long, default_value_t = false)]
    echo_flag: bool,
    #[arg(short, long, default_value_t = false)]
    summary_score: bool,
    ///Do not include any alphanumeric characters ('0..9')
    #[arg(long, default_value_t = false)]
    no_numbers: bool,
    ///Do not include lowercase letters ('a..z')
    #[arg(long, default_value_t = false)]
    no_lowercase: bool,
    ///Do not include uppercase letters ('A..Z')
    #[arg(long, default_value_t = false)]
    no_uppercase: bool,
    ///Do not include symbols (i.e. '&', '£', '#', '*')
    #[arg(long, default_value_t = false)]
    no_symbols: bool,
    ///Do not include any space characters (' ')
    #[arg(long, default_value_t = false)]
    no_spaces: bool,
    ///Do not include characters together that visually appear similar (capital 'i' vs 'l')
    #[arg(long, default_value_t = false)]
    exclude_similar_characters: bool,
}

fn allow_paste_before_termination() {
    sleep(Duration::from_millis(100));
    exit(0);
}

fn get_score_and_message(pword: &str) -> (f64, String) {
    let score = passwords::scorer::score(&passwords::analyzer::analyze(pword));
    let message = match score.round() {
        0.0..20. => "is very dangerous (may be cracked within few seconds)".to_string(),
        20.0..40. => "is dangerous".to_string(),
        40.0..60. => "is very weak".to_string(),
        60.0..80. => "is weak".to_string(),
        80.0..90. => "is good".to_string(),
        90.0..95. => "is strong".to_string(),
        95.0..99. => "is very strong".to_string(),
        99.0..=100. => "is invulnerable".to_string(),
        _other => format!("WARN: calculated password score outside of 0..100: {_other}, you should probably regen password and
            file a github issue"),
    };
    (score, message)
}
