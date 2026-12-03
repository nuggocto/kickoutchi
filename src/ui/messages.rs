//! Scrollable view of the complete kill results and errors.
//!
//! The status area shows a bounded preview. A long report, such as a tree
//! cleanup failure that lists every PID left stopped, stays readable here.

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::text::{Line, Span};

use crate::app::App;

use super::{ScrollableModal, render_scrollable_modal, status_messages, theme::Theme};

pub(crate) fn render(frame: &mut Frame, area: Rect, app: &App, theme: Theme) -> u16 {
    let messages = status_messages(app);
    let lines = if messages.is_empty() {
        vec![Line::raw("No kill results or errors to show.")]
    } else {
        let mut lines = Vec::with_capacity(messages.len() * 2);
        for message in messages {
            if !lines.is_empty() {
                lines.push(Line::raw(""));
            }
            lines.push(Line::raw(message));
        }
        lines
    };
    let footer = Line::from(vec![
        Span::styled("Up/Down", theme.key()),
        Span::raw(" scroll  "),
        Span::styled("End", theme.key()),
        Span::raw(" last line  "),
        Span::styled("Esc", theme.key()),
        Span::raw(" closes"),
    ]);
    render_scrollable_modal(
        frame,
        area,
        ScrollableModal {
            title: "Kill Results and Errors",
            lines,
            warning: None,
            footer,
        },
        app.modal_scroll(),
        theme,
    )
}
