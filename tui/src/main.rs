// SPDX-License-Identifier: AGPL-3.0-or-later

mod app;
mod cert;
mod ui;

use app::{deploy_noninteractive, Step, Wizard};
use crossterm::event::{self, Event, KeyCode, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use std::io::stdout;
use std::path::PathBuf;

fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let mut noninteractive = false;
    let mut output_dir = PathBuf::from(".");
    let mut host = "127.0.0.1".to_string();
    let mut https_port: u16 = 443;
    let mut udp_port: u16 = 3478;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--noninteractive" => noninteractive = true,
            "--output-dir" => output_dir = PathBuf::from(args.next().unwrap_or_else(|| ".".into())),
            "--host" => host = args.next().unwrap_or_else(|| "127.0.0.1".into()),
            "--https-port" => https_port = args.next().and_then(|v| v.parse().ok()).unwrap_or(443),
            "--udp-port" => udp_port = args.next().and_then(|v| v.parse().ok()).unwrap_or(3478),
            "--help" | "-h" => {
                println!("onexus-tui [--noninteractive] [--output-dir DIR] [--host HOST] [--https-port N] [--udp-port N]");
                return Ok(());
            }
            other => anyhow::bail!("未知参数: {other}"),
        }
    }
    if noninteractive {
        return deploy_noninteractive(output_dir, &host, https_port, udp_port);
    }
    run_interactive(output_dir)
}

fn run_interactive(output_dir: PathBuf) -> anyhow::Result<()> {
    enable_raw_mode()?;
    let mut screen = stdout();
    execute!(screen, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(screen);
    let mut terminal = Terminal::new(backend)?;
    let mut wizard = Wizard::new(output_dir);
    let result = loop {
        terminal.draw(|frame| ui::draw(frame, &wizard))?;
        let event = event::read()?;
        if let Event::Key(key) = event {
            match key.code {
                KeyCode::Char('q') => break Ok(()),
                KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => break Ok(()),
                KeyCode::Char(ch) => wizard.handle_char(ch),
                KeyCode::Backspace => wizard.handle_backspace(),
                KeyCode::Tab => {
                    if wizard.step == Step::Network && wizard.focus < 2 {
                        wizard.focus += 1;
                    }
                }
                KeyCode::Enter => {
                    wizard.handle_enter();
                }
                KeyCode::Esc => break Ok(()),
                _ => {}
            }
        }
    };
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    result
}
