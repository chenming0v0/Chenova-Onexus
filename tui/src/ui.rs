// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::app::{Step, Wizard};
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};
use ratatui::Frame;

pub fn draw(frame: &mut Frame, wizard: &Wizard) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .margin(2)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(8),
            Constraint::Length(3),
        ])
        .split(frame.area());
    let title = Paragraph::new(Line::from(vec![
        Span::styled(
            "Chenova-Onexus",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" 部署向导"),
    ]))
    .block(Block::default().borders(Borders::BOTTOM));
    frame.render_widget(title, chunks[0]);

    let body = match wizard.step {
        Step::Welcome => vec![
            Line::from("将生成自签 TLS 证书并输出两项凭证："),
            Line::from(""),
            Line::from("  1. 服务器 URL"),
            Line::from("  2. 证书 SHA-256 指纹（客户端首次连接时核对）"),
            Line::from(""),
            Line::from("产物：cert.pem / key.pem / config.toml"),
            Line::from(""),
            Line::from(Span::styled(
                "按 Enter 继续，q 退出",
                Style::default().fg(Color::Yellow),
            )),
        ],
        Step::Network => vec![
            input_line("对外地址/域名", &wizard.host, wizard.focus == 0),
            input_line("HTTPS 端口", &wizard.https_port, wizard.focus == 1),
            input_line("UDP 端口 (STUN)", &wizard.udp_port, wizard.focus == 2),
            Line::from(""),
            Line::from(Span::styled(
                "Tab 切换字段，Enter 确认；最后一个字段 Enter 开始生成",
                Style::default().fg(Color::Yellow),
            )),
        ],
        Step::Done => {
            let mut lines = vec![Line::from(Span::styled(
                "部署完成，两项凭证：",
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            ))];
            if let Some(result) = &wizard.result {
                lines.push(Line::from(""));
                lines.push(Line::from(format!("服务器 URL：{}", result.url)));
                lines.push(Line::from(format!(
                    "证书指纹：SHA256:{}",
                    result.fingerprint
                )));
            }
            lines.push(Line::from(""));
            lines.push(Line::from("产物已写入输出目录，启动服务："));
            lines.push(Line::from(
                "  onexus-server --config <输出目录>/config.toml",
            ));
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "按 q 退出",
                Style::default().fg(Color::Yellow),
            )));
            lines
        }
    };
    frame.render_widget(
        Paragraph::new(body).block(Block::default().borders(Borders::ALL).title("步骤")),
        chunks[1],
    );
    let footer = if let Some(error) = &wizard.error {
        Paragraph::new(error.as_str()).style(Style::default().fg(Color::Red))
    } else {
        Paragraph::new("M1 向导：仅生成证书与配置，服务部署请按 README 操作")
            .style(Style::default().fg(Color::DarkGray))
    };
    frame.render_widget(footer, chunks[2]);
}

fn input_line(label: &str, value: &str, focused: bool) -> Line<'static> {
    let cursor = if focused { "▏" } else { "" };
    let style = if focused {
        Style::default().fg(Color::Cyan)
    } else {
        Style::default()
    };
    Line::from(vec![
        Span::raw(format!("{label}：")),
        Span::styled(format!("{value}{cursor}"), style),
    ])
}
